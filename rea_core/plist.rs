//! Property list reader for XML, binary, JSON, and OpenStep documents.
//! Dates, data, UIDs, non-finite reals, and oversized integers stay typed
//! in the decoded value. The reader does not shell out.
#![allow(dead_code)]

use crate::Json;
use crate::Json::{Arr, Bool, Null, Num, Obj, Str};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &["inspect_plist"];
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXPANSIONS: usize = 200_000;
const DEFAULT_DEPTH: usize = 997;
const SAFE_INT: i128 = 9_007_199_254_740_991;

pub struct Parsed {
    pub format: &'static str,
    pub value: Json,
    pub limitations: Vec<String>,
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_plist" => inspect_plist(args),
        other => Err(format!("{other} is not provided by the property list reader")),
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

pub fn inspect_plist(args: &Json) -> Result<Json, String> {
    let _deadline = begin_deadline(args)?;
    let requested_path = opt_str(args, "path")?;
    let path = if let Some(info_plist) = crate::desktop_app::active_bundle_info_plist() {
        match requested_path {
            None | Some("") => info_plist,
            Some(path) if crate::desktop_app::is_active_binary_path(path) => info_plist,
            Some(path) => crate::desktop_app::resolve_active_bundle_resource_path(path)?
                .unwrap_or_else(|| PathBuf::from(path)),
        }
    } else {
        PathBuf::from(require_path(args)?)
    };
    let path = path.to_string_lossy().into_owned();
    check_deadline()?;
    let bytes = read_bytes(&path, MAX_BYTES)?;
    check_deadline()?;
    let parsed = parse_plist(&bytes)?;
    let digest = sha256_checked(&bytes)?;
    let mut fields = vec![
        ("format", s(parsed.format)),
        ("value", parsed.value.clone()),
        ("bundle", bundle_of(&parsed.value)),
        ("source_path", s(&path)),
        ("source_sha256", s(&digest)),
        ("provenance", Arr(Vec::new())),
        ("limitations", strings(&parsed.limitations)),
    ];
    if let Some(root) = resource_root(&path, &parsed.value, &digest)? {
        fields.push(("resource_root", root));
    }
    check_deadline()?;
    Ok(obj(fields))
}

pub fn parse_plist(bytes: &[u8]) -> Result<Parsed, String> {
    parse_plist_depth(bytes, DEFAULT_DEPTH)
}

pub fn parse_plist_depth(bytes: &[u8], max_depth: usize) -> Result<Parsed, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!(
            "Property list exceeds the {MAX_BYTES}-byte input allowance"
        ));
    }
    // Versions 00 and 01 share one object table, offset table, and trailer.
    if is_binary_plist(bytes) {
        return parse_binary(bytes, max_depth);
    }
    let (text, decoded) = decode_text(bytes)?;
    let trimmed = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if looks_like_xml(trimmed)? {
        return parse_xml(&text, decoded, max_depth);
    }
    if looks_like_json(trimmed)? {
        return parse_json_plist(trimmed, max_depth);
    }
    // A JSON text may be any value, including a scalar. Try that parse only
    // when the document is entirely one JSON scalar; otherwise an OpenStep
    // word, number, or quoted string keeps its own reader.
    if json_scalar_candidate(trimmed) {
        match parse_json_plist(trimmed, max_depth) {
            Ok(parsed) => return Ok(parsed),
            Err(error) if deadline_elapsed(&error) => return Err(error),
            Err(_) => {}
        }
    }
    if looks_like_openstep(trimmed) {
        return parse_openstep(trimmed, max_depth);
    }
    Err("Property list format was not recognized".into())
}

fn is_binary_plist(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes.starts_with(b"bplist") && matches!(&bytes[6..8], b"00" | b"01")
}

fn deadline_elapsed(error: &str) -> bool {
    error.contains("native_command_timeout_ms elapsed")
}

fn json_scalar_candidate(text: &str) -> bool {
    matches!(
        text.as_bytes().first().copied(),
        Some(b'"' | b't' | b'f' | b'n' | b'-' | b'0'..=b'9')
    )
}

fn looks_like_xml(text: &str) -> Result<bool, String> {
    if !text.starts_with('<') {
        return Ok(false);
    }
    Ok(!is_openstep_data_document(text)?)
}

fn is_openstep_data_document(text: &str) -> Result<bool, String> {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'<') {
        return Ok(false);
    }
    let mut index = 1usize;
    let mut digits = 0usize;
    let mut closed = false;
    let mut seen = 0usize;
    while index < bytes.len() {
        seen += 1;
        if seen % 16384 == 0 {
            check_deadline()?;
        }
        match bytes[index] {
            b' ' | b'\t' | b'\n' | b'\r' => index += 1,
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                digits += 1;
                index += 1;
            }
            b'>' => {
                closed = true;
                index += 1;
                break;
            }
            _ => return Ok(false),
        }
    }
    if !closed || digits == 0 {
        return Ok(false);
    }
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\n' | b'\r') {
        seen += 1;
        if seen % 16384 == 0 {
            check_deadline()?;
        }
        index += 1;
    }
    Ok(index == bytes.len())
}

fn looks_like_json(text: &str) -> Result<bool, String> {
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'[') {
        return Ok(true);
    }
    if bytes.first() != Some(&b'{') {
        return Ok(false);
    }
    let mut index = 1usize;
    let mut seen = 0usize;
    while matches!(bytes.get(index), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        index += 1;
        seen += 1;
        if seen % 16384 == 0 {
            check_deadline()?;
        }
    }
    match bytes.get(index) {
        None | Some(b'}') => Ok(true),
        Some(b'"') => json_key_is_followed_by_colon(bytes, index),
        _ => Ok(false),
    }
}

fn json_key_is_followed_by_colon(bytes: &[u8], quote_at: usize) -> Result<bool, String> {
    let mut index = quote_at + 1;
    let mut seen = 0usize;
    while index < bytes.len() {
        seen += 1;
        if seen % 16384 == 0 {
            check_deadline()?;
        }
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index >= bytes.len() {
                    return Ok(false);
                }
                index += 1;
            }
            b'"' => {
                index += 1;
                while matches!(bytes.get(index), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                    index += 1;
                    seen += 1;
                    if seen % 16384 == 0 {
                        check_deadline()?;
                    }
                }
                return Ok(bytes.get(index) == Some(&b':'));
            }
            _ => index += 1,
        }
    }
    Ok(false)
}

fn find_slice(text: &str, start: usize, needle: &str) -> Result<Option<usize>, String> {
    let hay = text.as_bytes();
    let pat = needle.as_bytes();
    if pat.is_empty() || start > hay.len() || pat.len() > hay.len() {
        return Ok(None);
    }
    let last = hay.len() - pat.len();
    if start > last {
        return Ok(None);
    }
    let mut index = start;
    let mut seen = 0usize;
    loop {
        if seen % 16384 == 0 {
            check_deadline()?;
        }
        seen += 1;
        if &hay[index..index + pat.len()] == pat {
            return Ok(Some(index));
        }
        if index == last {
            return Ok(None);
        }
        index += 1;
    }
}

fn looks_like_openstep(text: &str) -> bool {
    matches!(
        text.as_bytes().first().copied(),
        Some(
            b'{' | b'(' | b'"' | b'\'' | b'<' | b'/'
                | b'A'..=b'Z'
                | b'a'..=b'z'
                | b'_'
                | b'.'
                | b'$'
                | b'0'..=b'9'
                | b'+'
                | b'-'
        )
    )
}

pub fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub fn s(value: &str) -> Json {
    Str(value.to_string())
}

pub fn n_i64(value: i64) -> Json {
    Num(value.to_string())
}

pub fn n_u64(value: u64) -> Json {
    Num(value.to_string())
}

pub fn flag(value: bool) -> Json {
    Bool(value)
}

pub fn strings(items: &[String]) -> Json {
    Arr(items.iter().map(|item| Str(item.clone())).collect())
}

pub fn coverage(items: Vec<Json>, total: Option<u64>, exhaustive: bool, limitations: Vec<String>) -> Json {
    obj(vec![
        ("items", Arr(items)),
        ("total", total.map(n_u64).unwrap_or(Null)),
        ("exhaustive", flag(exhaustive)),
        ("limitations", strings(&limitations)),
    ])
}

pub fn require_path(args: &Json) -> Result<&str, String> {
    match opt_str(args, "path")? {
        Some(path) if !path.is_empty() => Ok(path),
        _ => Err("path is required; no bundle or binary session is open".into()),
    }
}

pub fn opt_str<'a>(args: &'a Json, key: &str) -> Result<Option<&'a str>, String> {
    let Obj(map) = args else {
        return Err("Expected object".into());
    };
    match map.get(key) {
        None | Some(Null) => Ok(None),
        Some(Str(value)) => Ok(Some(value)),
        Some(_) => Err(format!("{key} must be text")),
    }
}

pub fn opt_i64(args: &Json, key: &str, default: i64, min: i64, max: i64) -> Result<i64, String> {
    let Obj(map) = args else {
        return Err("Expected object".into());
    };
    let Some(value) = map.get(key) else {
        return Ok(default);
    };
    let parsed = match value {
        Num(raw) => raw.parse::<i64>().map_err(|_| format!("{key} must be an integer"))?,
        Null => return Ok(default),
        _ => return Err(format!("{key} must be an integer")),
    };
    if parsed < min || parsed > max {
        return Err(format!("{key} must be from {min} to {max}"));
    }
    Ok(parsed)
}

pub fn read_bytes(path: &str, max: usize) -> Result<Vec<u8>, String> {
    // Stat before opening. Opening a FIFO blocks, so a later deadline check
    // cannot bound that path. A raced replacement is opened without blocking
    // and rejected from the opened descriptor's type.
    check_deadline()?;
    let meta = std::fs::metadata(path).map_err(|error| format!("{path}: {error}"))?;
    if !is_regular_file(&meta.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > max as u64 {
        return Err(format!("{path} exceeds the {max}-byte input allowance"));
    }
    check_deadline()?;
    let file = open_regular(path)?;
    let opened = file.metadata().map_err(|error| format!("{path}: {error}"))?;
    if !is_regular_file(&opened.file_type()) {
        return Err(format!("{path} is not a regular file"));
    }
    if opened.len() > max as u64 {
        return Err(format!("{path} exceeds the {max}-byte input allowance"));
    }
    let mut limited = file.take((max as u64).saturating_add(1));
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        check_deadline()?;
        let read = limited.read(&mut buf).map_err(|error| format!("{path}: {error}"))?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..read]);
        if bytes.len() > max {
            return Err(format!("{path} exceeds the {max}-byte input allowance"));
        }
    }
    Ok(bytes)
}

fn open_regular(path: &str) -> Result<File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux uses 0x800. Other Unix targets use 0x4. Either flag makes a
        // FIFO open return instead of waiting for a writer.
        const NONBLOCK: i32 = if cfg!(any(target_os = "linux", target_os = "android")) {
            0x800
        } else {
            0x4
        };
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(NONBLOCK)
            .open(path)
            .map_err(|error| format!("{path}: {error}"))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|error| format!("{path}: {error}"))
    }
}

pub fn is_regular_file(kind: &std::fs::FileType) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        kind.is_file() && !kind.is_fifo() && !kind.is_socket() && !kind.is_block_device() && !kind.is_char_device()
    }
    #[cfg(not(unix))]
    {
        kind.is_file()
    }
}

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = Cell::new(None);
}

pub struct Deadline {
    active: bool,
}

impl Drop for Deadline {
    fn drop(&mut self) {
        if self.active {
            DEADLINE.with(|slot| slot.set(None));
        }
    }
}

pub fn begin_deadline(args: &Json) -> Result<Deadline, String> {
    let Obj(map) = args else {
        return Err("Expected object".into());
    };
    let deadline = match map.get("native_command_timeout_ms") {
        None | Some(Null) => None,
        Some(Num(raw)) => {
            let ms: u64 = raw.parse().map_err(|_| timeout_message(raw))?;
            if !(1..=2_147_483_647).contains(&ms) {
                return Err(timeout_message(raw));
            }
            Some(Instant::now() + Duration::from_millis(ms))
        }
        Some(_) => return Err("native_command_timeout_ms must be an integer from 1 to 2147483647".into()),
    };
    DEADLINE.with(|slot| slot.set(deadline));
    Ok(Deadline { active: true })
}

fn timeout_message(raw: &str) -> String {
    format!("native_command_timeout_ms must be an integer from 1 to 2147483647; received {raw}")
}

pub fn check_deadline() -> Result<(), String> {
    DEADLINE.with(|slot| match slot.get() {
        Some(deadline) if Instant::now() >= deadline => {
            Err("native_command_timeout_ms elapsed before the inspection finished".into())
        }
        _ => Ok(()),
    })
}

pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::hash(bytes))
}

fn sha256_checked(bytes: &[u8]) -> Result<String, String> {
    Ok(hex(&Sha256::hash_interruptible(bytes)?))
}

pub fn bundle_of(value: &Json) -> Json {
    let field = |name: &str| -> Json {
        let Obj(map) = value else {
            return Null;
        };
        match map.get(name) {
            Some(Str(text)) => Str(text.clone()),
            _ => Null,
        }
    };
    obj(vec![
        ("identifier", field("CFBundleIdentifier")),
        ("executable", field("CFBundleExecutable")),
        ("name", field("CFBundleName")),
        ("version", field("CFBundleVersion")),
        ("short_version", field("CFBundleShortVersionString")),
    ])
}

fn resource_root(path: &str, value: &Json, _digest: &str) -> Result<Option<Json>, String> {
    let file = Path::new(path);
    let Some(name) = file.file_name().and_then(|item| item.to_str()) else {
        return Ok(None);
    };
    if !name.eq_ignore_ascii_case("Info.plist") {
        return Ok(None);
    }
    let Some(parent) = file.parent() else {
        return Ok(None);
    };
    let parent_name = parent.file_name().and_then(|item| item.to_str()).unwrap_or("");
    let (layout, root) = if parent_name.eq_ignore_ascii_case("Contents") {
        ("contents", parent.parent().unwrap_or(parent))
    } else if parent_name.eq_ignore_ascii_case("Resources") {
        ("flattened-framework", parent.parent().unwrap_or(parent))
    } else {
        ("root", parent)
    };
    let executable = match bundle_of(value) {
        Obj(map) => match map.get("executable") {
            Some(Str(name)) if !name.is_empty() => Some(name.clone()),
            _ => None,
        },
        _ => None,
    };
    let canonical = std::fs::canonicalize(root).ok();
    let (executable_sha, executable_limit) = match executable {
        Some(name) if !contained_relative(&name) => (None, Some("CFBundleExecutable is outside the bundle and was not read".to_string())),
        Some(name) => match canonical.as_ref() {
            Some(root_canon) => {
                // A Contents/Info.plist bundle keeps its executable in Contents/MacOS.
                let candidate = if layout == "contents" {
                    parent.join("MacOS").join(&name)
                } else {
                    root.join(&name)
                };
                match std::fs::canonicalize(&candidate) {
                    Ok(full) if full.starts_with(root_canon) => {
                        let text = full.to_string_lossy();
                        match read_bytes(&text, MAX_BYTES) {
                            Ok(bytes) => (Some(sha256_checked(&bytes)?), None),
                            Err(error) => (None, Some(error)),
                        }
                    }
                    _ => (None, Some("CFBundleExecutable is outside the bundle and was not read".to_string())),
                }
            }
            None => (None, Some("Bundle root could not be canonicalized; the executable was not read".to_string())),
        },
        None => (None, None),
    };
    Ok(Some(obj(vec![
        ("caller_path", s(&root.to_string_lossy())),
        ("canonical_path", canonical.as_ref().map(|item| s(&item.to_string_lossy())).unwrap_or(Null)),
        ("info_plist_path", s(path)),
        ("layout", s(layout)),
        ("executable_sha256", executable_sha.map(|value| s(&value)).unwrap_or(Null)),
        ("executable_limit", executable_limit.as_deref().map(s).unwrap_or(Null)),
    ])))
}

fn contained_relative(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    let path = Path::new(name);
    if path.is_absolute() {
        return false;
    }
    path.components().all(|component| matches!(component, Component::Normal(_)))
}

struct Notes {
    non_finite: u64,
    negative_zero: u64,
    unknown_dates: u64,
    dictionaries: u64,
    replaced: u64,
    expansions: usize,
    names: Vec<String>,
    names_omitted: bool,
}

impl Notes {
    fn new() -> Self {
        Self {
            non_finite: 0,
            negative_zero: 0,
            unknown_dates: 0,
            dictionaries: 0,
            replaced: 0,
            expansions: 0,
            names: Vec::new(),
            names_omitted: false,
        }
    }

    fn charge(&mut self) -> Result<(), String> {
        self.expansions = self.expansions.saturating_add(1);
        if self.expansions > MAX_EXPANSIONS {
            return Err(format!("Property list exceeds {MAX_EXPANSIONS} object expansions"));
        }
        Ok(())
    }

    fn duplicate(&mut self, key: &str) {
        self.replaced += 1;
        if self.names.iter().any(|item| item == key) {
            return;
        }
        if self.names.len() < 8 {
            self.names.push(key.to_string());
        } else {
            self.names_omitted = true;
        }
    }

    fn finish(self) -> Vec<String> {
        let mut out = Vec::new();
        if self.negative_zero > 0 {
            out.push(format!(
                "{} negative-zero real value(s) are reported as {{ \"$plist_type\": \"real\", \"value\": \"-0\" }} because a JSON number cannot carry the sign of zero.",
                self.negative_zero
            ));
        }
        if self.non_finite > 0 {
            out.push(format!(
                "{} non-finite real value(s) are reported as {{ \"$plist_type\": \"real\", \"value\": \"<spelling>\" }} using canonical numeric labels nan, +infinity or -infinity because a JSON number cannot carry them.",
                self.non_finite
            ));
        }
        if self.unknown_dates > 0 {
            out.push(format!(
                "{} date value(s) are reported as {{ \"$plist_type\": \"date\", \"iso8601\": null }} because the decoder could not represent their timestamps.",
                self.unknown_dates
            ));
        }
        if self.replaced > 0 {
            let mut names = self
                .names
                .iter()
                .map(|name| format!("\"{}\"", escape_excerpt(name)))
                .collect::<Vec<_>>()
                .join(", ");
            if self.names_omitted {
                names.push_str(", ...");
            }
            out.push(format!(
                "{} dictionary(ies) declare a key more than once ({names}). REA kept the last value for each key; {} earlier value(s) are not reported, and other plist readers may keep a different one.",
                self.dictionaries, self.replaced
            ));
        }
        out
    }
}

fn escape_excerpt(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars().take(64) {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    if value.chars().count() > 64 {
        out.push('…');
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodedText {
    Utf8,
    Utf16Le,
    Utf16Be,
}

fn decode_text(bytes: &[u8]) -> Result<(String, DecodedText), String> {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return Ok((utf16(bytes, true)?, DecodedText::Utf16Le));
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return Ok((utf16(bytes, false)?, DecodedText::Utf16Be));
    }
    let start = if bytes.starts_with(&[0xef, 0xbb, 0xbf]) { 3 } else { 0 };
    let text = String::from_utf8(bytes[start..].to_vec()).map_err(|_| "Property list text is not valid UTF-8")?;
    Ok((text, DecodedText::Utf8))
}

fn utf16(bytes: &[u8], little: bool) -> Result<String, String> {
    if bytes.len() < 2 || (bytes.len() - 2) % 2 != 0 {
        return Err("UTF-16 property list is truncated".into());
    }
    let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
    for (index, pair) in bytes[2..].chunks_exact(2).enumerate() {
        if index % 16384 == 0 {
            check_deadline()?;
        }
        units.push(if little { u16::from_le_bytes([pair[0], pair[1]]) } else { u16::from_be_bytes([pair[0], pair[1]]) });
    }
    String::from_utf16(&units).map_err(|_| "UTF-16 property list is not valid text".into())
}

fn normalize_xml_newlines(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut seen = 0usize;
    while let Some(ch) = chars.next() {
        seen += 1;
        if seen % 16384 == 0 {
            check_deadline()?;
        }
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_xml(text: &str, decoded: DecodedText, max_depth: usize) -> Result<Parsed, String> {
    let normalized = normalize_xml_newlines(text)?;
    ensure_xml_chars(&normalized)?;
    let mut xml = Xml { s: &normalized, i: 0, decoded };
    let mut notes = Notes::new();
    xml.take_xml_declaration()?;
    xml.skip_prolog()?;
    let (name, empty) = xml.open()?;
    if name != "plist" {
        return Err("Property list document element must be plist".into());
    }
    if empty {
        return Err("Empty plist element".into());
    }
    // The document element is not a nested value. A nested plist element is
    // not a property-list object, so a wrapper chain cannot recurse here.
    // Container nesting uses a heap stack so the default depth cannot overflow
    // the process stack.
    let value = xml.value(max_depth, &mut notes)?;
    xml.close("plist")?;
    xml.skip_misc()?;
    if xml.i != xml.s.len() {
        return Err("Trailing data after property list".into());
    }
    Ok(Parsed { format: "xml", value, limitations: notes.finish() })
}

fn xml_char_allowed(ch: char) -> bool {
    let code = ch as u32;
    code == 0x9
        || code == 0xA
        || code == 0xD
        || (0x20..=0xD7FF).contains(&code)
        || (0xE000..=0xFFFD).contains(&code)
        || (0x10000..=0x10FFFF).contains(&code)
}

fn excluded_xml_char(ch: char) -> String {
    format!(
        "Property list text contains a character excluded from XML documents: U+{:04X}",
        ch as u32
    )
}

fn ensure_xml_chars(text: &str) -> Result<(), String> {
    for (index, ch) in text.chars().enumerate() {
        if index % 16384 == 0 {
            check_deadline()?;
        }
        if !xml_char_allowed(ch) {
            return Err(excluded_xml_char(ch));
        }
    }
    Ok(())
}

struct Xml<'a> {
    s: &'a str,
    i: usize,
    decoded: DecodedText,
}

enum XmlFrame {
    Array {
        items: Vec<Json>,
    },
    Dict {
        map: BTreeMap<String, Json>,
        seen: BTreeSet<String>,
        replaced: bool,
        key: Option<String>,
    },
}

impl<'a> Xml<'a> {
    fn skip_misc(&mut self) -> Result<(), String> {
        self.skip_markup(false)
    }

    fn skip_prolog(&mut self) -> Result<(), String> {
        self.skip_markup(true)
    }

    fn skip_markup(&mut self, allow_doctype: bool) -> Result<(), String> {
        let mut seen_doctype = false;
        loop {
            self.skip_ws()?;
            if self.i >= self.s.len() {
                break;
            }
            if self.s[self.i..].starts_with("]]>") {
                return Err("Character data contains ']]>'".into());
            }
            if self.s[self.i..].starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if self.s[self.i..].starts_with("<?") {
                self.skip_processing_instruction()?;
                continue;
            }
            if allow_doctype && self.s[self.i..].starts_with("<!DOCTYPE") {
                if seen_doctype {
                    return Err("Repeated document type declaration".into());
                }
                seen_doctype = true;
                self.skip_doctype()?;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn take_xml_declaration(&mut self) -> Result<(), String> {
        if !self.s[self.i..].starts_with("<?xml") {
            return Ok(());
        }
        match self.s[self.i + 5..].chars().next() {
            Some(' ' | '\t' | '\n' | '\r' | '?') => self.parse_xml_declaration(),
            _ => Ok(()),
        }
    }

    fn parse_xml_declaration(&mut self) -> Result<(), String> {
        self.i += "<?xml".len();
        self.require_decl_space()?;
        self.expect_keyword("version")?;
        self.parse_eq()?;
        let version = self.declaration_literal()?;
        if !xml_version_syntax(&version) {
            return Err("Malformed declaration".into());
        }
        if version != "1.0" {
            return Err("Unsupported XML version".into());
        }
        if self.has_decl_space() {
            self.skip_ws()?;
            if self.s[self.i..].starts_with("encoding") {
                self.expect_keyword("encoding")?;
                self.parse_eq()?;
                let encoding = self.declaration_literal()?;
                self.accept_encoding(&encoding)?;
                if self.has_decl_space() {
                    self.skip_ws()?;
                    if self.s[self.i..].starts_with("standalone") {
                        self.expect_keyword("standalone")?;
                        self.parse_standalone_value()?;
                    }
                }
            } else if self.s[self.i..].starts_with("standalone") {
                self.expect_keyword("standalone")?;
                self.parse_standalone_value()?;
            }
        }
        self.skip_ws()?;
        if self.s[self.i..].starts_with("?>") {
            self.i += 2;
            return Ok(());
        }
        Err("Malformed declaration".into())
    }

    fn require_decl_space(&mut self) -> Result<(), String> {
        if !self.has_decl_space() {
            return Err("Malformed declaration".into());
        }
        self.skip_ws()
    }

    fn has_decl_space(&self) -> bool {
        matches!(self.s[self.i..].chars().next(), Some(' ' | '\t' | '\n' | '\r'))
    }

    fn expect_keyword(&mut self, keyword: &str) -> Result<(), String> {
        if !self.s[self.i..].starts_with(keyword) {
            return Err("Malformed declaration".into());
        }
        let after = self.i + keyword.len();
        match self.s[after..].chars().next() {
            Some(' ' | '\t' | '\n' | '\r' | '=') => {
                self.i = after;
                Ok(())
            }
            _ => Err("Malformed declaration".into()),
        }
    }

    fn parse_eq(&mut self) -> Result<(), String> {
        self.skip_ws()?;
        if !self.s[self.i..].starts_with('=') {
            return Err("Malformed declaration".into());
        }
        self.i += 1;
        self.skip_ws()?;
        Ok(())
    }

    fn declaration_literal(&mut self) -> Result<String, String> {
        let quote = self.s[self.i..].chars().next().ok_or("Malformed declaration")?;
        if quote != '"' && quote != '\'' {
            return Err("Malformed declaration".into());
        }
        self.i += quote.len_utf8();
        let end = find_slice(self.s, self.i, &quote.to_string())?.ok_or("Malformed declaration")?;
        let raw = &self.s[self.i..end];
        if raw.chars().any(|ch| ch == '<' || ch == '&' || ch.is_whitespace()) {
            return Err("Malformed declaration".into());
        }
        self.i = end + quote.len_utf8();
        Ok(raw.to_string())
    }

    fn accept_encoding(&self, encoding: &str) -> Result<(), String> {
        if !encoding_syntax(encoding) {
            return Err("Malformed declaration".into());
        }
        let ascii = encoding.eq_ignore_ascii_case("us-ascii") || encoding.eq_ignore_ascii_case("ascii");
        let utf8 = encoding.eq_ignore_ascii_case("utf-8");
        let utf16 = encoding.eq_ignore_ascii_case("utf-16");
        let utf16_le = encoding.eq_ignore_ascii_case("utf-16le");
        let utf16_be = encoding.eq_ignore_ascii_case("utf-16be");
        if !(ascii || utf8 || utf16 || utf16_le || utf16_be) {
            return Err("XML declaration encoding is not supported".into());
        }
        let matches_bytes = if ascii {
            self.decoded == DecodedText::Utf8 && self.document_is_ascii()?
        } else if utf8 {
            self.decoded == DecodedText::Utf8
        } else if utf16 {
            matches!(self.decoded, DecodedText::Utf16Le | DecodedText::Utf16Be)
        } else if utf16_le {
            self.decoded == DecodedText::Utf16Le
        } else {
            self.decoded == DecodedText::Utf16Be
        };
        if !matches_bytes {
            return Err("XML declaration encoding does not match the document".into());
        }
        Ok(())
    }

    fn document_is_ascii(&self) -> Result<bool, String> {
        for (index, byte) in self.s.bytes().enumerate() {
            if index % 16384 == 0 {
                check_deadline()?;
            }
            if !byte.is_ascii() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn parse_standalone_value(&mut self) -> Result<(), String> {
        self.parse_eq()?;
        let value = self.declaration_literal()?;
        if value == "yes" || value == "no" {
            Ok(())
        } else {
            Err("Malformed declaration".into())
        }
    }

    fn skip_comment(&mut self) -> Result<(), String> {
        self.i += 4;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            if self.s[self.i..].starts_with("--") {
                if self.s[self.i..].starts_with("-->") {
                    self.i += 3;
                    return Ok(());
                }
                return Err("XML comment contains '--'".into());
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            self.i += ch.len_utf8();
        }
        Err("Unterminated comment".into())
    }

    fn skip_doctype(&mut self) -> Result<(), String> {
        // doctypedecl ::= '<!DOCTYPE' S Name (S ExternalID)? S? ('[' intSubset ']' S?)? '>'
        self.i += "<!DOCTYPE".len();
        self.require_decl_space()?;
        self.take_xml_name()?;
        self.skip_ws()?;
        if self.starts_keyword("SYSTEM") {
            self.take_keyword("SYSTEM")?;
            self.require_decl_space()?;
            self.system_literal()?;
        } else if self.starts_keyword("PUBLIC") {
            self.take_keyword("PUBLIC")?;
            self.require_decl_space()?;
            self.pubid_literal()?;
            self.require_decl_space()?;
            self.system_literal()?;
        }
        self.skip_ws()?;
        if self.s[self.i..].starts_with('[') {
            self.skip_internal_subset()?;
            self.skip_ws()?;
        }
        if self.s[self.i..].starts_with('>') {
            self.i += 1;
            return Ok(());
        }
        Err("Malformed declaration".into())
    }

    fn starts_keyword(&self, keyword: &str) -> bool {
        self.s[self.i..].starts_with(keyword)
    }

    fn take_keyword(&mut self, keyword: &str) -> Result<(), String> {
        if !self.starts_keyword(keyword) {
            return Err("Malformed declaration".into());
        }
        let after = self.i + keyword.len();
        match self.s[after..].chars().next() {
            Some(' ' | '\t' | '\n' | '\r') => {
                self.i = after;
                Ok(())
            }
            _ => Err("Malformed declaration".into()),
        }
    }

    fn take_xml_name(&mut self) -> Result<(), String> {
        let ch = self.s[self.i..].chars().next().ok_or("Malformed declaration")?;
        if !(ch.is_ascii_alphabetic() || ch == '_' || ch == ':') {
            return Err("Malformed declaration".into());
        }
        self.i += ch.len_utf8();
        let mut seen = 0usize;
        while let Some(ch) = self.s[self.i..].chars().next() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == ':' || ch == '.' {
                self.i += ch.len_utf8();
                seen += 1;
                if seen % 16384 == 0 {
                    check_deadline()?;
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn system_literal(&mut self) -> Result<(), String> {
        let _ = self.quoted_span()?;
        Ok(())
    }

    fn pubid_literal(&mut self) -> Result<(), String> {
        let literal = self.quoted_span()?;
        if literal.chars().all(pubid_char) {
            Ok(())
        } else {
            Err("Malformed declaration".into())
        }
    }

    fn quoted_span(&mut self) -> Result<String, String> {
        let quote = self.s[self.i..].chars().next().ok_or("Malformed declaration")?;
        if quote != '"' && quote != '\'' {
            return Err("Malformed declaration".into());
        }
        self.i += quote.len_utf8();
        let start = self.i;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            if ch == quote {
                let raw = self.s[start..self.i].to_string();
                self.i += quote.len_utf8();
                return Ok(raw);
            }
            self.i += ch.len_utf8();
        }
        Err("Unterminated declaration".into())
    }

    fn skip_internal_subset(&mut self) -> Result<(), String> {
        self.i += 1;
        let mut depth = 1i32;
        let mut quote = None;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            if quote.is_none() && self.s[self.i..].starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if quote.is_none() && self.s[self.i..].starts_with("<?") {
                self.skip_processing_instruction()?;
                continue;
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            self.i += ch.len_utf8();
            if let Some(mark) = quote {
                if ch == mark {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err("Unterminated declaration".into())
    }

    fn skip_ws(&mut self) -> Result<(), String> {
        let mut seen = 0usize;
        while let Some(ch) = self.s[self.i..].chars().next() {
            if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
                self.i += ch.len_utf8();
                seen += 1;
                if seen % 16384 == 0 {
                    check_deadline()?;
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn value(&mut self, max_depth: usize, notes: &mut Notes) -> Result<Json, String> {
        let mut stack: Vec<XmlFrame> = Vec::new();
        loop {
            check_deadline()?;
            if !stack.is_empty() {
                self.skip_misc()?;
                let closing = self.s[self.i..].starts_with("</");
                let waiting_for_key = matches!(stack.last(), Some(XmlFrame::Dict { key: None, .. }));
                let waiting_for_value = matches!(stack.last(), Some(XmlFrame::Dict { key: Some(_), .. }));
                if closing {
                    if waiting_for_value {
                        return Err("Dictionary entry is missing a value".into());
                    }
                    let frame = stack.pop().unwrap();
                    match &frame {
                        XmlFrame::Array { .. } => self.close("array")?,
                        XmlFrame::Dict { .. } => self.close("dict")?,
                    }
                    let value = match frame {
                        XmlFrame::Array { items } => Arr(items),
                        XmlFrame::Dict { map, replaced, .. } => {
                            if replaced {
                                notes.dictionaries += 1;
                            }
                            Obj(map.into())
                        }
                    };
                    if let Some(done) = deliver_xml(&mut stack, value, notes)? {
                        return Ok(done);
                    }
                    continue;
                }
                if waiting_for_key {
                    let (name, empty) = self.open()?;
                    if name != "key" {
                        return Err("Dictionary entry is missing a key".into());
                    }
                    let text = if empty {
                        String::new()
                    } else {
                        let text = self.text()?;
                        self.close("key")?;
                        text
                    };
                    if let Some(XmlFrame::Dict { key, .. }) = stack.last_mut() {
                        *key = Some(text);
                    }
                    continue;
                }
            }
            if stack.len() > max_depth {
                return Err(format!("Property list exceeds {max_depth} nesting levels"));
            }
            self.skip_misc()?;
            let (name, empty) = self.open()?;
            // An empty container used to return without a frame, so one extra
            // nesting level slipped past the stack-length check.
            if matches!(name.as_str(), "array" | "dict") && stack.len() >= max_depth {
                return Err(format!("Property list exceeds {max_depth} nesting levels"));
            }
            let produced = if empty {
                Some(self.empty_element(&name, notes)?)
            } else {
                match name.as_str() {
                    "array" => {
                        stack.push(XmlFrame::Array { items: Vec::new() });
                        None
                    }
                    "dict" => {
                        stack.push(XmlFrame::Dict {
                            map: BTreeMap::new(),
                            seen: BTreeSet::new(),
                            replaced: false,
                            key: None,
                        });
                        None
                    }
                    _ => Some(self.scalar_element(&name, notes)?),
                }
            };
            if let Some(value) = produced {
                if let Some(done) = deliver_xml(&mut stack, value, notes)? {
                    return Ok(done);
                }
            }
        }
    }

    fn empty_element(&mut self, name: &str, notes: &mut Notes) -> Result<Json, String> {
        Ok(match name {
            "true" => Bool(true),
            "false" => Bool(false),
            "string" => Str(String::new()),
            "array" => Arr(Vec::new()),
            "dict" => Obj(crate::JsonObject::new()),
            "data" => data_value(""),
            "date" => {
                notes.unknown_dates += 1;
                date_value(None)
            }
            "integer" | "real" => return Err(format!("Empty {name} element")),
            other => return Err(format!("Unsupported property list element {other}")),
        })
    }

    fn scalar_element(&mut self, name: &str, notes: &mut Notes) -> Result<Json, String> {
        match name {
            "string" => {
                let text = self.text()?;
                self.close(name)?;
                Ok(Str(text))
            }
            "integer" => {
                let text = self.text()?;
                self.close("integer")?;
                integer_value(text.trim())
            }
            "real" => {
                let text = self.text()?;
                self.close("real")?;
                real_value(text.trim(), notes)
            }
            "date" => {
                let text = self.text()?;
                self.close("date")?;
                let trimmed = text.trim();
                if trimmed.is_empty() || !is_iso8601_date(trimmed) {
                    notes.unknown_dates += 1;
                    Ok(unparsed_date(if trimmed.is_empty() { None } else { Some(trimmed) }))
                } else {
                    Ok(date_value(Some(trimmed)))
                }
            }
            "data" => {
                let text = self.text()?;
                self.close("data")?;
                let raw = decode_base64(&text)?;
                Ok(data_value(&encode_base64_limited(&raw)?))
            }
            "true" => {
                self.close("true")?;
                Ok(Bool(true))
            }
            "false" => {
                self.close("false")?;
                Ok(Bool(false))
            }
            other => Err(format!("Unsupported property list element {other}")),
        }
    }

    fn open(&mut self) -> Result<(String, bool), String> {
        self.skip_misc()?;
        if !self.s[self.i..].starts_with('<') || self.s[self.i..].starts_with("</") {
            return Err("Expected a property list element".into());
        }
        self.i += 1;
        let start = self.i;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == ':' || ch == '.' {
                self.i += ch.len_utf8();
            } else {
                break;
            }
        }
        if start == self.i {
            return Err("Expected an element name".into());
        }
        let name = self.s[start..self.i].to_string();
        let first = name.chars().next().unwrap();
        if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
            return Err("Malformed element name".into());
        }
        let mut attributes = BTreeSet::new();
        loop {
            let before_ws = self.i;
            self.skip_ws()?;
            if self.i >= self.s.len() {
                return Err("Unterminated element".into());
            }
            if self.s[self.i..].starts_with("/>") {
                self.i += 2;
                return Ok((name, true));
            }
            if self.s[self.i..].starts_with('>') {
                self.i += 1;
                return Ok((name, false));
            }
            if self.i == before_ws {
                return Err("Expected whitespace before an attribute".into());
            }
            let attribute = self.attribute()?;
            if !attributes.insert(attribute.clone()) {
                return Err(format!("Duplicate attribute {attribute}"));
            }
        }
    }

    fn attribute(&mut self) -> Result<String, String> {
        let start = self.i;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == ':' || ch == '.' {
                self.i += ch.len_utf8();
            } else {
                break;
            }
        }
        if start == self.i {
            return Err("Expected an attribute name".into());
        }
        let name = self.s[start..self.i].to_string();
        let first = name.chars().next().unwrap();
        if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
            return Err("Expected an attribute name".into());
        }
        self.skip_ws()?;
        if !self.s[self.i..].starts_with('=') {
            return Err("Expected '=' after an attribute name".into());
        }
        self.i += 1;
        self.skip_ws()?;
        let quote = self.s[self.i..].chars().next().ok_or("Unterminated attribute")?;
        if quote != '"' && quote != '\'' {
            return Err("Attribute value must be quoted".into());
        }
        self.i += quote.len_utf8();
        let end = find_slice(self.s, self.i, &quote.to_string())?.ok_or("Unterminated attribute")?;
        let raw = &self.s[self.i..end];
        if raw.contains('<') {
            return Err("Attribute value contains '<'".into());
        }
        decode_entities(raw)?;
        self.i = end + quote.len_utf8();
        Ok(name)
    }

    fn close(&mut self, name: &str) -> Result<(), String> {
        self.skip_misc()?;
        let end = format!("</{name}>");
        if !self.s[self.i..].starts_with(&end) {
            let found: String = self.s[self.i..].chars().take(32).collect();
            return Err(format!("Expected {end}, found {found}"));
        }
        self.i += end.len();
        Ok(())
    }

    fn text(&mut self) -> Result<String, String> {
        let mut decoded = String::new();
        let mut raw_start = self.i;
        let mut seen = 0usize;
        loop {
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            seen += 1;
            if self.i >= self.s.len() {
                return Err("Unterminated text".into());
            }
            if self.s[self.i..].starts_with("]]>") {
                return Err("Character data contains ']]>'".into());
            }
            if self.s[self.i..].starts_with('<') {
                if self.i > raw_start {
                    decoded.push_str(&decode_entities(&self.s[raw_start..self.i])?);
                }
                if self.s[self.i..].starts_with("<![CDATA[") {
                    self.i += "<![CDATA[".len();
                    let end = find_slice(self.s, self.i, "]]>")?.ok_or("Unterminated CDATA")?;
                    decoded.push_str(&self.s[self.i..end]);
                    self.i = end + "]]>".len();
                    raw_start = self.i;
                    continue;
                }
                if self.s[self.i..].starts_with("<!--") {
                    self.skip_comment()?;
                    raw_start = self.i;
                    continue;
                }
                if self.s[self.i..].starts_with("<?") {
                    self.skip_processing_instruction()?;
                    raw_start = self.i;
                    continue;
                }
                break;
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            self.i += ch.len_utf8();
        }
        Ok(decoded)
    }

    fn skip_processing_instruction(&mut self) -> Result<(), String> {
        if !self.s[self.i..].starts_with("<?") {
            return Err("Expected a processing instruction".into());
        }
        self.i += 2;
        let start = self.i;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == ':' || ch == '.' {
                self.i += ch.len_utf8();
            } else {
                break;
            }
        }
        if start == self.i {
            return Err("Expected a processing instruction target".into());
        }
        let target = &self.s[start..self.i];
        let first = target.chars().next().unwrap();
        if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
            return Err("Expected a processing instruction target".into());
        }
        if target.eq_ignore_ascii_case("xml") {
            return Err("Processing instruction target xml is reserved".into());
        }
        if self.s[self.i..].starts_with("?>") {
            self.i += 2;
            return Ok(());
        }
        let ch = self.s[self.i..].chars().next().ok_or("Unterminated processing instruction")?;
        if ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r' {
            return Err("Expected whitespace after a processing instruction target".into());
        }
        let end = find_slice(self.s, self.i, "?>")?.ok_or("Unterminated processing instruction")?;
        self.i = end + 2;
        Ok(())
    }
}

fn deliver_xml(stack: &mut Vec<XmlFrame>, value: Json, notes: &mut Notes) -> Result<Option<Json>, String> {
    notes.charge()?;
    if stack.is_empty() {
        return Ok(Some(value));
    }
    match stack.last_mut().unwrap() {
        XmlFrame::Array { items } => items.push(value),
        XmlFrame::Dict { map, seen, replaced, key } => {
            let key_text = key.take().ok_or("Dictionary entry is missing a key")?;
            if !seen.insert(key_text.clone()) {
                *replaced = true;
                notes.duplicate(&key_text);
            }
            map.insert(key_text, value);
        }
    }
    Ok(None)
}

fn decode_entities(text: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    let mut seen = 0usize;
    while let Some(at) = find_slice(rest, 0, "&")? {
        seen += 1;
        if seen % 1024 == 0 {
            check_deadline()?;
        }
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let end = rest.find(';').ok_or("Unterminated entity")?;
        let name = &rest[..end];
        rest = &rest[end + 1..];
        let ch = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            other if other.starts_with('#') => numeric_character_reference(name, &other[1..])?,
            other => return Err(format!("Unsupported entity {other}")),
        };
        if !xml_char_allowed(ch) {
            return Err(excluded_xml_char(ch));
        }
        out.push(ch);
    }
    out.push_str(rest);
    Ok(out)
}

fn numeric_character_reference(name: &str, body: &str) -> Result<char, String> {
    // CharRef ::= '&#' [0-9]+ ';' | '&#x' [0-9a-fA-F]+ ';'
    // The hexadecimal marker is lowercase. A sign is not a digit.
    let (digits, radix) = if let Some(hex) = body.strip_prefix('x') {
        (hex, 16)
    } else {
        (body, 10)
    };
    let digits_ok = !digits.is_empty()
        && digits.bytes().all(|byte| if radix == 16 { byte.is_ascii_hexdigit() } else { byte.is_ascii_digit() });
    if !digits_ok {
        return Err(format!("Invalid entity {name}"));
    }
    let significant = digits.trim_start_matches('0');
    let significant = if significant.is_empty() { "0" } else { significant };
    if significant.len() > 8 {
        return Err(format!("Invalid entity {name}"));
    }
    let code = u32::from_str_radix(significant, radix).map_err(|_| format!("Invalid entity {name}"))?;
    char::from_u32(code).ok_or_else(|| format!("Invalid entity {name}"))
}

fn pubid_char(ch: char) -> bool {
    matches!(ch, ' ' | '\r' | '\n' | 'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '\'' | '(' | ')' | '+' | ',' | '.' | '/' | ':' | '=' | '?' | ';' | '!' | '*' | '#' | '@' | '$' | '_' | '%')
}

fn integer_number(text: &str) -> Result<Json, String> {
    // A single leading plus is a sign, not part of the stored spelling.
    let spelling = if text.as_bytes().first() == Some(&b'+') {
        let rest = &text[1..];
        if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("Invalid integer {text}"));
        }
        rest
    } else {
        text
    };
    if spelling.is_empty() || !spelling.bytes().enumerate().all(|(index, byte)| byte.is_ascii_digit() || (index == 0 && byte == b'-')) {
        return Err(format!("Invalid integer {text}"));
    }
    if spelling == "-" || spelling.starts_with("-0") && spelling != "-0" || spelling.starts_with('0') && spelling != "0" {
        return Err(format!("Invalid integer {text}"));
    }
    let value: i128 = spelling.parse().map_err(|_| format!("Invalid integer {text}"))?;
    Ok(if (-SAFE_INT..=SAFE_INT).contains(&value) {
        Num(spelling.to_string())
    } else {
        obj(vec![("$plist_type", s("integer")), ("decimal", s(spelling))])
    })
}

fn integer_value(text: &str) -> Result<Json, String> {
    integer_number(text)
}

fn real_value(text: &str, notes: &mut Notes) -> Result<Json, String> {
    let label = match text {
        "inf" | "+inf" | "infinity" | "+infinity" | "Infinity" | "+Infinity" => Some("+infinity"),
        "-inf" | "-infinity" | "-Infinity" => Some("-infinity"),
        "nan" | "NaN" | "+nan" | "-nan" => Some("nan"),
        _ => None,
    };
    if let Some(label) = label {
        notes.non_finite += 1;
        return Ok(obj(vec![("$plist_type", s("real")), ("value", s(label))]));
    }
    let spelling = finite_real_spelling(text)?;
    let value: f64 = text
        .parse()
        .or_else(|_| spelling.parse())
        .map_err(|_| format!("Invalid real {text}"))?;
    if value == 0.0 && value.is_sign_negative() {
        notes.negative_zero += 1;
        return Ok(obj(vec![("$plist_type", s("real")), ("value", s("-0"))]));
    }
    if !value.is_finite() {
        notes.non_finite += 1;
        let label = if value.is_nan() { "nan" } else if value.is_sign_positive() { "+infinity" } else { "-infinity" };
        return Ok(obj(vec![("$plist_type", s("real")), ("value", s(label))]));
    }
    Ok(Num(json_real_spelling(text, value)))
}

fn json_real_spelling(text: &str, value: f64) -> String {
    if let Ok(spelling) = finite_real_spelling(text) {
        if spelling.parse::<f64>().ok().is_some_and(|parsed| parsed.to_bits() == value.to_bits()) {
            return spelling;
        }
    }
    format_exact_real(value)
}

fn finite_real_spelling(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut negative = false;
    if bytes.first() == Some(&b'+') {
        index = 1;
    } else if bytes.first() == Some(&b'-') {
        negative = true;
        index = 1;
    }
    let int_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
        if index % 16384 == 0 {
            check_deadline()?;
        }
    }
    let int_end = index;
    let mut frac_start = None;
    let mut frac_end = None;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        frac_start = Some(index);
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            if index % 16384 == 0 {
                check_deadline()?;
            }
        }
        frac_end = Some(index);
    }
    let had_int = int_end > int_start;
    let had_frac = frac_start.zip(frac_end).is_some_and(|(start, end)| end > start);
    // Digits are required before a decimal point. "5." is a real; ".5" is not.
    if !had_int {
        return Err(format!("Invalid real {text}"));
    }
    let mut exp_mark = None;
    let mut exp_sign = None;
    let mut exp_start = 0usize;
    let mut exp_end = 0usize;
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        exp_mark = Some(bytes[index] as char);
        index += 1;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            exp_sign = Some(bytes[index] as char);
            index += 1;
        }
        exp_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            if index % 16384 == 0 {
                check_deadline()?;
            }
        }
        exp_end = index;
        if exp_end == exp_start {
            return Err(format!("Invalid real {text}"));
        }
    }
    if index != bytes.len() {
        return Err(format!("Invalid real {text}"));
    }
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    let int_digits = &text[int_start..int_end];
    let stripped = int_digits.trim_start_matches('0');
    if stripped.is_empty() {
        out.push('0');
    } else {
        out.push_str(stripped);
    }
    if had_frac {
        out.push('.');
        out.push_str(&text[frac_start.unwrap()..frac_end.unwrap()]);
    }
    if let Some(mark) = exp_mark {
        out.push(mark);
        if let Some(sign) = exp_sign {
            out.push(sign);
        }
        out.push_str(&text[exp_start..exp_end]);
    }
    Ok(out)
}

fn data_value(encoded: &str) -> Json {
    obj(vec![("$plist_type", s("data")), ("base64", s(encoded))])
}

fn date_value(text: Option<&str>) -> Json {
    obj(vec![
        ("$plist_type", s("date")),
        ("iso8601", text.map(s).unwrap_or(Null)),
    ])
}

fn unparsed_date(text: Option<&str>) -> Json {
    let mut fields = vec![
        ("$plist_type", s("date")),
        ("iso8601", Null),
    ];
    if let Some(text) = text {
        fields.push(("unparsed", s(text)));
    }
    obj(fields)
}

fn dated_exact(iso: Option<&str>, seconds: f64) -> Json {
    obj(vec![
        ("$plist_type", s("date")),
        ("iso8601", iso.map(s).unwrap_or(Null)),
        ("absolute_seconds", s(&format_exact_real(seconds))),
    ])
}

fn is_iso8601_date(text: &str) -> bool {
    iso8601_date(text).is_some()
}

fn iso8601_date(text: &str) -> Option<()> {
    let bytes = text.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = parse_digits(&bytes[0..4])?;
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if bytes.len() == 10 {
        return Some(());
    }
    if bytes.len() < 20 || bytes[10] != b'T' || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let hour = parse_digits(&bytes[11..13])?;
    let minute = parse_digits(&bytes[14..16])?;
    let second = parse_digits(&bytes[17..19])?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut at = 19;
    if bytes.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        while bytes.get(at).is_some_and(|byte| byte.is_ascii_digit()) {
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    match bytes.get(at) {
        Some(b'Z') if at + 1 == bytes.len() => Some(()),
        Some(b'+') | Some(b'-') => {
            at += 1;
            if bytes.len() != at + 5 || bytes.get(at + 2) != Some(&b':') {
                return None;
            }
            let zone_hour = parse_digits(&bytes[at..at + 2])?;
            let zone_minute = parse_digits(&bytes[at + 3..at + 5])?;
            if zone_hour <= 23 && zone_minute <= 59 { Some(()) } else { None }
        }
        _ => None,
    }
}

fn parse_digits(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || !bytes.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn uid_value(number: Json) -> Json {
    obj(vec![("CF$UID", number)])
}

fn non_negative_uid(text: &str) -> Result<Json, String> {
    if text.starts_with('-') {
        return Err(format!("UID must be a non-negative integer; received {text}"));
    }
    integer_number(text)
}

pub fn uid_integer(value: &Json) -> Option<u128> {
    match value {
        Num(raw) if !raw.starts_with('-') => raw.parse().ok(),
        Obj(map) => {
            if map.get("$plist_type").and_then(|item| item.text().ok()) != Some("integer") {
                return None;
            }
            let decimal = map.get("decimal")?.text().ok()?;
            if decimal.starts_with('-') {
                return None;
            }
            decimal.parse().ok()
        }
        _ => None,
    }
}

fn parse_openstep(text: &str, max_depth: usize) -> Result<Parsed, String> {
    let mut parser = OpenStep { s: text, i: 0 };
    let mut notes = Notes::new();
    let value = parser.value(max_depth, &mut notes)?;
    parser.skip()?;
    if parser.i != parser.s.len() {
        return Err("Trailing data after property list".into());
    }
    Ok(Parsed { format: "openstep", value, limitations: notes.finish() })
}

struct OpenStep<'a> {
    s: &'a str,
    i: usize,
}

enum OsPhase {
    Key,
    Value,
    Semi,
}

enum OsFrame {
    Array { items: Vec<Json>, want_value: bool },
    Dict {
        map: BTreeMap<String, Json>,
        seen: BTreeSet<String>,
        replaced: bool,
        key: Option<String>,
        phase: OsPhase,
    },
}

fn deliver_openstep(stack: &mut Vec<OsFrame>, value: Json, notes: &mut Notes) -> Result<Option<Json>, String> {
    notes.charge()?;
    if stack.is_empty() {
        return Ok(Some(value));
    }
    match stack.last_mut().unwrap() {
        OsFrame::Array { items, want_value } => {
            items.push(value);
            *want_value = false;
        }
        OsFrame::Dict { map, seen, replaced, key, phase } => {
            let key_text = key.take().ok_or("Expected an OpenStep dictionary key")?;
            if !seen.insert(key_text.clone()) {
                *replaced = true;
                notes.duplicate(&key_text);
            }
            map.insert(key_text, value);
            *phase = OsPhase::Semi;
        }
    }
    Ok(None)
}

impl<'a> OpenStep<'a> {
    fn starts(&self, token: &str) -> bool {
        self.s[self.i..].starts_with(token)
    }

    fn skip(&mut self) -> Result<(), String> {
        loop {
            let start = self.i;
            let mut seen = 0usize;
            while let Some(ch) = self.s[self.i..].chars().next() {
                if matches!(ch, ' ' | '\t' | '\n' | '\r') {
                    self.i += ch.len_utf8();
                    seen += 1;
                    if seen % 16384 == 0 {
                        check_deadline()?;
                    }
                } else {
                    break;
                }
            }
            if self.starts("//") {
                self.i += 2;
                while self.i < self.s.len() {
                    let ch = self.s[self.i..].chars().next().unwrap();
                    if ch == '\n' || ch == '\r' {
                        break;
                    }
                    self.i += ch.len_utf8();
                    seen += 1;
                    if seen % 16384 == 0 {
                        check_deadline()?;
                    }
                }
                continue;
            }
            if self.starts("/*") {
                self.skip_block_comment()?;
                continue;
            }
            if self.i == start {
                break;
            }
        }
        Ok(())
    }

    fn skip_block_comment(&mut self) -> Result<(), String> {
        self.i += 2;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            if self.starts("*/") {
                self.i += 2;
                return Ok(());
            }
            let ch = self.s[self.i..].chars().next().unwrap();
            self.i += ch.len_utf8();
        }
        Err("Unterminated comment".into())
    }

    fn value(&mut self, max_depth: usize, notes: &mut Notes) -> Result<Json, String> {
        let mut stack: Vec<OsFrame> = Vec::new();
        loop {
            check_deadline()?;
            let step = match stack.last() {
                Some(OsFrame::Array { want_value: false, .. }) => 1,
                Some(OsFrame::Dict { phase: OsPhase::Key, .. }) => 2,
                Some(OsFrame::Dict { phase: OsPhase::Semi, .. }) => 3,
                _ => 0,
            };
            if step == 1 {
                if let Some(done) = self.finish_array_separator(&mut stack, notes)? {
                    return Ok(done);
                }
                continue;
            }
            if step == 2 {
                self.skip()?;
                let key = self.token_string()?;
                self.skip()?;
                if !self.starts("=") {
                    return Err("Expected '=' after an OpenStep dictionary key".into());
                }
                self.i += 1;
                if let Some(OsFrame::Dict { key: slot, phase, .. }) = stack.last_mut() {
                    *slot = Some(key);
                    *phase = OsPhase::Value;
                }
                continue;
            }
            if step == 3 {
                if let Some(done) = self.finish_dict_separator(&mut stack, notes)? {
                    return Ok(done);
                }
                continue;
            }
            if stack.len() > max_depth {
                return Err(format!("Property list exceeds {max_depth} nesting levels"));
            }
            self.skip()?;
            if self.i >= self.s.len() {
                return Err("Expected an OpenStep value".into());
            }
            if (self.starts("{") || self.starts("(")) && stack.len() >= max_depth {
                return Err(format!("Property list exceeds {max_depth} nesting levels"));
            }
            let produced = if self.starts("{") {
                self.begin_dict(&mut stack)?
            } else if self.starts("(") {
                self.begin_array(&mut stack)?
            } else if self.starts("<") {
                Some(self.data()?)
            } else if self.starts("\"") || self.starts("'") {
                Some(Str(self.quoted()?))
            } else {
                Some(Str(self.unquoted()?))
            };
            if let Some(value) = produced {
                if let Some(done) = deliver_openstep(&mut stack, value, notes)? {
                    return Ok(done);
                }
            }
        }
    }

    fn finish_array_separator(&mut self, stack: &mut Vec<OsFrame>, notes: &mut Notes) -> Result<Option<Json>, String> {
        self.skip()?;
        if self.starts(")") {
            self.i += 1;
            return self.pop_array(stack, notes);
        }
        if self.starts(",") {
            self.i += 1;
            self.skip()?;
            if self.starts(")") {
                self.i += 1;
                return self.pop_array(stack, notes);
            }
            if let Some(OsFrame::Array { want_value, .. }) = stack.last_mut() {
                *want_value = true;
            }
            return Ok(None);
        }
        Err("Expected ',' or ')' in an OpenStep array".into())
    }

    fn pop_array(&mut self, stack: &mut Vec<OsFrame>, notes: &mut Notes) -> Result<Option<Json>, String> {
        let Some(OsFrame::Array { items, .. }) = stack.pop() else {
            return Err("OpenStep array walker stopped".into());
        };
        deliver_openstep(stack, Arr(items), notes)
    }

    fn finish_dict_separator(&mut self, stack: &mut Vec<OsFrame>, notes: &mut Notes) -> Result<Option<Json>, String> {
        self.skip()?;
        if !self.starts(";") {
            return Err("Expected ';' after an OpenStep dictionary value".into());
        }
        self.i += 1;
        self.skip()?;
        if self.starts("}") {
            self.i += 1;
            let Some(OsFrame::Dict { map, replaced, .. }) = stack.pop() else {
                return Err("OpenStep dictionary walker stopped".into());
            };
            if replaced {
                notes.dictionaries += 1;
            }
            return deliver_openstep(stack, Obj(map.into()), notes);
        }
        if let Some(OsFrame::Dict { phase, .. }) = stack.last_mut() {
            *phase = OsPhase::Key;
        }
        Ok(None)
    }

    fn begin_dict(&mut self, stack: &mut Vec<OsFrame>) -> Result<Option<Json>, String> {
        self.i += 1;
        self.skip()?;
        if self.starts("}") {
            self.i += 1;
            return Ok(Some(Obj(crate::JsonObject::new())));
        }
        stack.push(OsFrame::Dict {
            map: BTreeMap::new(),
            seen: BTreeSet::new(),
            replaced: false,
            key: None,
            phase: OsPhase::Key,
        });
        Ok(None)
    }

    fn begin_array(&mut self, stack: &mut Vec<OsFrame>) -> Result<Option<Json>, String> {
        self.i += 1;
        self.skip()?;
        if self.starts(")") {
            self.i += 1;
            return Ok(Some(Arr(Vec::new())));
        }
        stack.push(OsFrame::Array { items: Vec::new(), want_value: true });
        Ok(None)
    }

    fn token_string(&mut self) -> Result<String, String> {
        if self.starts("\"") || self.starts("'") {
            self.quoted()
        } else {
            self.unquoted()
        }
    }

    fn quoted(&mut self) -> Result<String, String> {
        let quote = self.s[self.i..].chars().next().ok_or("Unterminated string")?;
        self.i += quote.len_utf8();
        let mut out = String::new();
        let mut seen = 0usize;
        loop {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let ch = self.s[self.i..].chars().next().ok_or("Unterminated string")?;
            self.i += ch.len_utf8();
            if ch == quote {
                return Ok(out);
            }
            if ch != '\\' {
                out.push(ch);
                continue;
            }
            let escaped = self.s[self.i..].chars().next().ok_or("Unterminated string")?;
            if escaped == '\n' || escaped == '\r' {
                self.i += escaped.len_utf8();
                if escaped == '\r' && self.s[self.i..].starts_with('\n') {
                    self.i += 1;
                }
                continue;
            }
            out.push(self.escape()?);
        }
    }

    fn escape(&mut self) -> Result<char, String> {
        let ch = self.s[self.i..].chars().next().ok_or("Unterminated string")?;
        self.i += ch.len_utf8();
        match ch {
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'a' => Ok('\u{7}'),
            'b' => Ok('\u{8}'),
            'f' => Ok('\u{c}'),
            'v' => Ok('\u{b}'),
            '\\' | '"' | '\'' => Ok(ch),
            'u' | 'U' => self.hex_escape(),
            '0'..='7' => self.octal_escape(ch),
            _ => Err("Unsupported string escape".into()),
        }
    }

    fn hex_escape(&mut self) -> Result<char, String> {
        let end = self.i.checked_add(4).ok_or("Short unicode escape")?;
        let hex = self.s.get(self.i..end).ok_or("Short unicode escape")?;
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Invalid unicode escape".into());
        }
        self.i = end;
        let code = u32::from_str_radix(hex, 16).map_err(|_| "Invalid unicode escape")?;
        char::from_u32(code).ok_or_else(|| "Invalid unicode escape".to_string())
    }

    fn octal_escape(&mut self, first: char) -> Result<char, String> {
        let mut value = first.to_digit(8).ok_or("Invalid string escape")?;
        for _ in 0..2 {
            let Some(ch) = self.s[self.i..].chars().next() else {
                break;
            };
            let Some(digit) = ch.to_digit(8) else {
                break;
            };
            self.i += ch.len_utf8();
            value = value * 8 + digit;
        }
        char::from_u32(value).ok_or_else(|| "Invalid string escape".to_string())
    }

    fn unquoted(&mut self) -> Result<String, String> {
        let start = self.i;
        let mut seen = 0usize;
        while self.i < self.s.len() {
            let ch = self.s[self.i..].chars().next().unwrap();
            if matches!(ch, ' ' | '\t' | '\n' | '\r' | '=' | ';' | ',' | '{' | '}' | '(' | ')' | '<' | '>' | '"' | '\'') {
                break;
            }
            if ch == '/' && (self.s[self.i..].starts_with("//") || self.s[self.i..].starts_with("/*")) {
                break;
            }
            self.i += ch.len_utf8();
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
        }
        if self.i == start {
            return Err("Expected an OpenStep value".into());
        }
        Ok(self.s[start..self.i].to_string())
    }

    fn data(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut hex = String::new();
        let mut seen = 0usize;
        loop {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let ch = self.s[self.i..].chars().next().ok_or("Unterminated OpenStep data")?;
            self.i += ch.len_utf8();
            match ch {
                '>' => break,
                ' ' | '\t' | '\n' | '\r' => {}
                '0'..='9' | 'a'..='f' | 'A'..='F' => hex.push(ch),
                _ => return Err("OpenStep data contains a non-hex digit".into()),
            }
        }
        if hex.len() % 2 != 0 {
            return Err("OpenStep data has an odd number of digits".into());
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        let digits = hex.as_bytes();
        let mut index = 0usize;
        while index < digits.len() {
            if index % 32768 == 0 {
                check_deadline()?;
            }
            let pair = std::str::from_utf8(&digits[index..index + 2]).map_err(|_| "Invalid OpenStep data")?;
            bytes.push(u8::from_str_radix(pair, 16).map_err(|_| "Invalid OpenStep data")?);
            index += 2;
        }
        Ok(data_value(&encode_base64_limited(&bytes)?))
    }
}

fn parse_json_plist(text: &str, max_depth: usize) -> Result<Parsed, String> {
    let mut parser = JsonText { s: text.as_bytes(), i: 0 };
    let mut notes = Notes::new();
    let value = parser.value(max_depth, &mut notes)?;
    parser.skip()?;
    if parser.i != parser.s.len() {
        return Err("Trailing JSON after property list".into());
    }
    Ok(Parsed { format: "json", value, limitations: notes.finish() })
}

struct JsonText<'a> {
    s: &'a [u8],
    i: usize,
}

enum JsonPhase {
    Key,
    Value,
    Comma,
}

enum JsonFrame {
    Array { items: Vec<Json>, want_value: bool },
    Object {
        map: BTreeMap<String, Json>,
        seen: BTreeSet<String>,
        replaced: bool,
        key: Option<String>,
        phase: JsonPhase,
    },
}

fn deliver_json(stack: &mut Vec<JsonFrame>, value: Json, notes: &mut Notes) -> Result<Option<Json>, String> {
    notes.charge()?;
    if stack.is_empty() {
        return Ok(Some(value));
    }
    match stack.last_mut().unwrap() {
        JsonFrame::Array { items, want_value } => {
            items.push(value);
            *want_value = false;
        }
        JsonFrame::Object { map, seen, replaced, key, phase } => {
            let key_text = key.take().ok_or("Missing colon")?;
            if !seen.insert(key_text.clone()) {
                *replaced = true;
                notes.duplicate(&key_text);
            }
            map.insert(key_text, value);
            *phase = JsonPhase::Comma;
        }
    }
    Ok(None)
}

impl<'a> JsonText<'a> {
    fn skip(&mut self) -> Result<(), String> {
        let mut seen = 0usize;
        while matches!(self.s.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
        }
        Ok(())
    }

    fn value(&mut self, max_depth: usize, notes: &mut Notes) -> Result<Json, String> {
        let mut stack: Vec<JsonFrame> = Vec::new();
        loop {
            check_deadline()?;
            let step = match stack.last() {
                Some(JsonFrame::Array { want_value: false, .. }) => 1,
                Some(JsonFrame::Object { phase: JsonPhase::Key, .. }) => 2,
                Some(JsonFrame::Object { phase: JsonPhase::Comma, .. }) => 3,
                _ => 0,
            };
            if step == 1 {
                self.skip()?;
                match self.s.get(self.i).copied() {
                    Some(b']') => {
                        self.i += 1;
                        let Some(JsonFrame::Array { items, .. }) = stack.pop() else {
                            return Err("JSON array walker stopped".into());
                        };
                        if let Some(done) = deliver_json(&mut stack, Arr(items), notes)? {
                            return Ok(done);
                        }
                    }
                    Some(b',') => {
                        self.i += 1;
                        if let Some(JsonFrame::Array { want_value, .. }) = stack.last_mut() {
                            *want_value = true;
                        }
                    }
                    _ => return Err("Missing comma".into()),
                }
                continue;
            }
            if step == 2 {
                self.skip()?;
                let key = self.string()?;
                self.skip()?;
                if self.s.get(self.i) != Some(&b':') {
                    return Err("Missing colon".into());
                }
                self.i += 1;
                if let Some(JsonFrame::Object { key: slot, phase, .. }) = stack.last_mut() {
                    *slot = Some(key);
                    *phase = JsonPhase::Value;
                }
                continue;
            }
            if step == 3 {
                self.skip()?;
                match self.s.get(self.i).copied() {
                    Some(b'}') => {
                        self.i += 1;
                        let Some(JsonFrame::Object { map, replaced, .. }) = stack.pop() else {
                            return Err("JSON object walker stopped".into());
                        };
                        if replaced {
                            notes.dictionaries += 1;
                        }
                        if let Some(done) = deliver_json(&mut stack, Obj(map.into()), notes)? {
                            return Ok(done);
                        }
                    }
                    Some(b',') => {
                        self.i += 1;
                        if let Some(JsonFrame::Object { phase, .. }) = stack.last_mut() {
                            *phase = JsonPhase::Key;
                        }
                    }
                    _ => return Err("Missing comma".into()),
                }
                continue;
            }
            if stack.len() > max_depth {
                return Err(format!("Property list exceeds {max_depth} nesting levels"));
            }
            self.skip()?;
            if matches!(self.s.get(self.i), Some(b'{' | b'[')) && stack.len() >= max_depth {
                return Err(format!("Property list exceeds {max_depth} nesting levels"));
            }
            let produced = match self.s.get(self.i).copied() {
                Some(b'{') => self.begin_object(&mut stack)?,
                Some(b'[') => self.begin_array(&mut stack)?,
                Some(b'"') => Some(Str(self.string()?)),
                Some(b't') => Some(self.literal(b"true", Bool(true))?),
                Some(b'f') => Some(self.literal(b"false", Bool(false))?),
                Some(b'n') => Some(self.literal(b"null", Null)?),
                Some(b'-' | b'0'..=b'9') => Some(self.number(notes)?),
                _ => return Err("Invalid JSON property list".into()),
            };
            if let Some(value) = produced {
                if let Some(done) = deliver_json(&mut stack, value, notes)? {
                    return Ok(done);
                }
            }
        }
    }

    fn begin_object(&mut self, stack: &mut Vec<JsonFrame>) -> Result<Option<Json>, String> {
        self.i += 1;
        self.skip()?;
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Some(Obj(crate::JsonObject::new())));
        }
        stack.push(JsonFrame::Object {
            map: BTreeMap::new(),
            seen: BTreeSet::new(),
            replaced: false,
            key: None,
            phase: JsonPhase::Key,
        });
        Ok(None)
    }

    fn begin_array(&mut self, stack: &mut Vec<JsonFrame>) -> Result<Option<Json>, String> {
        self.i += 1;
        self.skip()?;
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Some(Arr(Vec::new())));
        }
        stack.push(JsonFrame::Array { items: Vec::new(), want_value: true });
        Ok(None)
    }

    fn eat_digits(&mut self) -> Result<(), String> {
        let mut seen = 0usize;
        while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
        }
        Ok(())
    }

    fn literal(&mut self, word: &[u8], value: Json) -> Result<Json, String> {
        let end = self.i.checked_add(word.len()).ok_or("Invalid JSON literal")?;
        if self.s.get(self.i..end) != Some(word) {
            return Err("Invalid JSON literal".into());
        }
        self.i = end;
        Ok(value)
    }

    fn number(&mut self, notes: &mut Notes) -> Result<Json, String> {
        let start = self.i;
        if self.s.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        let digits = self.i;
        if self.s.get(self.i) == Some(&b'0') {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                return Err("JSON number has a leading zero".into());
            }
        } else if matches!(self.s.get(self.i), Some(b'1'..=b'9')) {
            self.eat_digits()?;
        } else {
            return Err("JSON number is missing digits".into());
        }
        if self.i == digits {
            return Err("JSON number is missing digits".into());
        }
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            let fraction = self.i;
            self.eat_digits()?;
            if self.i == fraction {
                return Err("JSON number is missing a fraction digit".into());
            }
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let exponent = self.i;
            self.eat_digits()?;
            if self.i == exponent {
                return Err("JSON number is missing an exponent digit".into());
            }
        }
        let literal = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "Invalid number")?;
        if literal == "-0" {
            notes.negative_zero += 1;
            return Ok(obj(vec![("$plist_type", s("real")), ("value", s("-0"))]));
        }
        Ok(Num(literal.to_string()))
    }

    fn string(&mut self) -> Result<String, String> {
        if self.s.get(self.i) != Some(&b'"') {
            return Err("Expected string".into());
        }
        self.i += 1;
        let mut out = Vec::new();
        let mut seen = 0usize;
        loop {
            seen += 1;
            if seen % 16384 == 0 {
                check_deadline()?;
            }
            let byte = *self.s.get(self.i).ok_or("Unterminated string")?;
            self.i += 1;
            match byte {
                b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8".into()),
                b'\\' => {
                    let escaped = *self.s.get(self.i).ok_or("Missing escape")?;
                    self.i += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' => out.push(escaped),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(10),
                        b'r' => out.push(13),
                        b't' => out.push(9),
                        b'u' => {
                            let code = self.utf16_unit()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&code) {
                                let mark = self.i.checked_add(2).ok_or("Lone UTF-16 surrogate in JSON string")?;
                                if self.s.get(self.i..mark) != Some(br"\u") {
                                    return Err("Lone UTF-16 surrogate in JSON string".into());
                                }
                                self.i += 2;
                                let low = self.utf16_unit()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("Invalid UTF-16 surrogate pair in JSON string".into());
                                }
                                0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("Lone UTF-16 surrogate in JSON string".into());
                            } else {
                                code
                            };
                            let ch = char::from_u32(scalar).ok_or("Invalid unicode scalar")?;
                            let mut buf = [0; 4];
                            out.extend(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                0x00..=0x1F => return Err("JSON string contains an unescaped control character".into()),
                _ => out.push(byte),
            }
        }
    }

    fn utf16_unit(&mut self) -> Result<u32, String> {
        let end = self.i.checked_add(4).ok_or("Short unicode escape")?;
        let hex = std::str::from_utf8(self.s.get(self.i..end).ok_or("Short unicode escape")?)
            .map_err(|_| "Invalid unicode")?;
        self.i = end;
        u32::from_str_radix(hex, 16).map_err(|_| "Invalid unicode escape".to_string())
    }
}

fn parse_binary(bytes: &[u8], max_depth: usize) -> Result<Parsed, String> {
    if bytes.len() < 40 {
        return Err("Binary property list trailer is truncated".into());
    }
    let trailer = bytes.len() - 32;
    let offset_size = bytes[trailer + 6] as usize;
    let ref_size = bytes[trailer + 7] as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return Err("Binary property list width is not supported".into());
    }
    let count = be_at(bytes, trailer + 8, 8)?;
    let top = be_at(bytes, trailer + 16, 8)?;
    let table = be_at(bytes, trailer + 24, 8)?;
    if count == 0 || count > MAX_EXPANSIONS as u128 || top >= count {
        return Err("Binary property list object table is invalid".into());
    }
    let count = usize::try_from(count).map_err(|_| "Binary property list object table is invalid".to_string())?;
    let top = usize::try_from(top).map_err(|_| "Binary property list object table is invalid".to_string())?;
    let table = usize::try_from(table).map_err(|_| "Binary property list offset table is outside the body".to_string())?;
    if table < 8 || table > trailer {
        return Err("Binary property list offset table is outside the body".into());
    }
    let table_end = table.checked_add(count.checked_mul(offset_size).ok_or("Offset table overflow")?).ok_or("Offset table overflow")?;
    if table_end > trailer {
        return Err("Binary property list offset table overlaps the trailer".into());
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        if index % 1024 == 0 {
            check_deadline()?;
        }
        let at = table.checked_add(index.checked_mul(offset_size).ok_or("Offset table overflow")?).ok_or("Offset table overflow")?;
        let wide = be_at(bytes, at, offset_size)?;
        let offset = usize::try_from(wide).map_err(|_| "Binary property list object offset is outside the object table".to_string())?;
        if offset < 8 || offset >= table {
            return Err("Binary property list object offset is outside the object table".into());
        }
        offsets.push(offset);
    }
    let mut notes = Notes::new();
    let utf8_strings = &bytes[6..8] == b"01";
    let value = binary_walk(bytes, &offsets, ref_size, table, top, max_depth, utf8_strings, &mut notes)?;
    Ok(Parsed { format: "binary", value, limitations: notes.finish() })
}

enum BinaryCollection {
    Array,
    OrderedSet,
    Set,
}

enum BinaryNode {
    Value(Json),
    Collection { kind: BinaryCollection, children: Vec<usize> },
    Dict { keys: Vec<usize>, values: Vec<usize> },
}

enum BinaryFrame {
    Collection {
        kind: BinaryCollection,
        index: usize,
        depth: usize,
        children: Vec<usize>,
        next: usize,
        items: Vec<Json>,
    },
    Dict {
        index: usize,
        depth: usize,
        keys: Vec<usize>,
        values: Vec<usize>,
        next: usize,
        key: Option<String>,
        map: BTreeMap<String, Json>,
        seen: BTreeSet<String>,
        replaced: bool,
    },
}

fn binary_walk(
    bytes: &[u8],
    offsets: &[usize],
    ref_size: usize,
    limit: usize,
    root: usize,
    max_depth: usize,
    utf8_strings: bool,
    notes: &mut Notes,
) -> Result<Json, String> {
    let mut visiting = vec![false; offsets.len()];
    let mut visits = 0usize;
    let mut stack: Vec<BinaryFrame> = Vec::new();
    let mut incoming: Option<Json> = None;
    let mut current = Some((root, 0usize));
    loop {
        check_deadline()?;
        if let Some(value) = incoming.take() {
            match stack.pop() {
                None => return Ok(value),
                Some(BinaryFrame::Collection { kind, index, depth, children, next, mut items }) => {
                    items.push(value);
                    let next = next + 1;
                    if next < children.len() {
                        let child = children[next];
                        stack.push(BinaryFrame::Collection { kind, index, depth, children, next, items });
                        current = Some((child, depth + 1));
                    } else {
                        visiting[index] = false;
                        incoming = Some(finish_collection(kind, items));
                    }
                }
                Some(BinaryFrame::Dict { index, depth, keys, values, next, key, mut map, mut seen, mut replaced }) => {
                    if key.is_none() {
                        let Str(text) = value else {
                            return Err("Dictionary key is not a string".into());
                        };
                        let child = values[next];
                        stack.push(BinaryFrame::Dict {
                            index,
                            depth,
                            keys,
                            values,
                            next,
                            key: Some(text),
                            map,
                            seen,
                            replaced,
                        });
                        current = Some((child, depth + 1));
                    } else {
                        let text = key.ok_or("Dictionary key is not a string")?;
                        if !seen.insert(text.clone()) {
                            replaced = true;
                            notes.duplicate(&text);
                        }
                        map.insert(text, value);
                        let next = next + 1;
                        if next < keys.len() {
                            let child = keys[next];
                            stack.push(BinaryFrame::Dict {
                                index,
                                depth,
                                keys,
                                values,
                                next,
                                key: None,
                                map,
                                seen,
                                replaced,
                            });
                            current = Some((child, depth + 1));
                        } else {
                            if replaced {
                                notes.dictionaries += 1;
                            }
                            visiting[index] = false;
                            incoming = Some(Obj(map.into()));
                        }
                    }
                }
            }
            continue;
        }
        let Some((index, depth)) = current.take() else {
            return Err("Binary property list walker stopped".into());
        };
        if depth > max_depth {
            return Err(format!("Property list exceeds {max_depth} nesting levels"));
        }
        if index >= offsets.len() {
            return Err("Object reference is outside the object table".into());
        }
        visits += 1;
        if visits > MAX_EXPANSIONS {
            return Err(format!("Property list exceeds {MAX_EXPANSIONS} object expansions"));
        }
        if visiting[index] {
            return Err("Property list contains a cycle".into());
        }
        visiting[index] = true;
        match binary_node(bytes, offsets, ref_size, limit, index, visits, utf8_strings, notes)? {
            BinaryNode::Value(value) => {
                visiting[index] = false;
                incoming = Some(value);
            }
            BinaryNode::Collection { kind, children } => {
                if depth >= max_depth {
                    return Err(format!("Property list exceeds {max_depth} nesting levels"));
                }
                if children.is_empty() {
                    visiting[index] = false;
                    incoming = Some(finish_collection(kind, Vec::new()));
                } else {
                    let child = children[0];
                    stack.push(BinaryFrame::Collection { kind, index, depth, children, next: 0, items: Vec::new() });
                    current = Some((child, depth + 1));
                }
            }
            BinaryNode::Dict { keys, values } => {
                if depth >= max_depth {
                    return Err(format!("Property list exceeds {max_depth} nesting levels"));
                }
                if keys.is_empty() {
                    visiting[index] = false;
                    incoming = Some(Obj(crate::JsonObject::new()));
                } else {
                    let child = keys[0];
                    stack.push(BinaryFrame::Dict {
                        index,
                        depth,
                        keys,
                        values,
                        next: 0,
                        key: None,
                        map: BTreeMap::new(),
                        seen: BTreeSet::new(),
                        replaced: false,
                    });
                    current = Some((child, depth + 1));
                }
            }
        }
    }
}

fn binary_node(
    bytes: &[u8],
    offsets: &[usize],
    ref_size: usize,
    limit: usize,
    index: usize,
    visits: usize,
    utf8_strings: bool,
    notes: &mut Notes,
) -> Result<BinaryNode, String> {
    let mut at = offsets[index];
    if at >= limit {
        return Err("Object extends past the object table".into());
    }
    let marker = *bytes.get(at).ok_or("Binary object is truncated")?;
    at += 1;
    Ok(match marker >> 4 {
        0x0 => BinaryNode::Value(match marker {
            0x00 => Null,
            0x08 => Bool(false),
            0x09 => Bool(true),
            _ => return Err(format!("Unsupported binary singleton {marker:#x}")),
        }),
        0x1 => {
            let power = marker & 0x0f;
            if power > 4 {
                return Err("Unsupported integer width".into());
            }
            let raw = slice(bytes, &mut at, 1usize << power, limit)?;
            BinaryNode::Value(signed_integer(raw)?)
        }
        0x2 => {
            let power = marker & 0x0f;
            if !matches!(power, 2 | 3) {
                return Err("Unsupported real width".into());
            }
            let raw = slice(bytes, &mut at, 1usize << power, limit)?;
            BinaryNode::Value(binary_real(raw, notes)?)
        }
        0x3 => {
            if marker != 0x33 {
                return Err("Unsupported date marker".into());
            }
            let raw = slice(bytes, &mut at, 8, limit)?;
            let seconds = f64::from_be_bytes(raw.try_into().map_err(|_| "Unsupported date marker")?);
            BinaryNode::Value(binary_date(seconds, notes))
        }
        0x4 => {
            let count = binary_count(bytes, &mut at, marker, limit)?;
            let raw = slice(bytes, &mut at, count, limit)?;
            BinaryNode::Value(data_value(&encode_base64_limited(raw)?))
        }
        0x5 => {
            let count = binary_count(bytes, &mut at, marker, limit)?;
            let raw = slice(bytes, &mut at, count, limit)?;
            ensure_ascii_bytes(raw)?;
            let text = std::str::from_utf8(raw).map_err(|_| "Binary ASCII string contains a non-ASCII byte")?;
            BinaryNode::Value(Str(text.to_string()))
        }
        0x7 => {
            if !utf8_strings {
                return Err("UTF-8 string marker requires a newer binary property list header".into());
            }
            let count = binary_count(bytes, &mut at, marker, limit)?;
            let raw = slice(bytes, &mut at, count, limit)?;
            check_deadline()?;
            let text = std::str::from_utf8(raw).map_err(|_| "Binary string is not UTF-8")?;
            BinaryNode::Value(Str(text.to_string()))
        }
        0x6 => {
            let count = binary_count(bytes, &mut at, marker, limit)?;
            let raw = slice(bytes, &mut at, count.checked_mul(2).ok_or("UTF-16 length overflow")?, limit)?;
            let mut units = Vec::with_capacity(raw.len() / 2);
            for (unit_index, pair) in raw.chunks_exact(2).enumerate() {
                if unit_index % 8192 == 0 {
                    check_deadline()?;
                }
                units.push(u16::from_be_bytes([pair[0], pair[1]]));
            }
            BinaryNode::Value(Str(String::from_utf16(&units).map_err(|_| "Binary string is not valid UTF-16")?))
        }
        0x8 => {
            let width = (marker & 0x0f) as usize + 1;
            let raw = slice(bytes, &mut at, width, limit)?;
            let number = be_unsigned(raw);
            let encoded = if number > SAFE_INT as u128 {
                obj(vec![("$plist_type", s("integer")), ("decimal", s(&number.to_string()))])
            } else {
                Num(number.to_string())
            };
            BinaryNode::Value(obj(vec![("$plist_type", s("uid")), ("UID", encoded)]))
        }
        0xA | 0xB | 0xC => {
            let count = binary_count(bytes, &mut at, marker, limit)?;
            prepare_container(count, 1, at, ref_size, limit, visits)?;
            scan_references(bytes, at, count, ref_size, offsets.len(), limit)?;
            let mut children = Vec::with_capacity(count);
            for child_index in 0..count {
                if child_index % 1024 == 0 {
                    check_deadline()?;
                }
                children.push(reference(bytes, &mut at, ref_size, offsets.len(), limit)?);
            }
            let kind = match marker >> 4 {
                0xA => BinaryCollection::Array,
                0xB => BinaryCollection::OrderedSet,
                _ => BinaryCollection::Set,
            };
            BinaryNode::Collection { kind, children }
        }
        0xD => {
            let count = binary_count(bytes, &mut at, marker, limit)?;
            let stride = ref_size.checked_mul(2).ok_or("Object reference table overflows")?;
            prepare_container(count, 2, at, stride, limit, visits)?;
            let pairs = count.checked_mul(2).ok_or("Object reference table overflows")?;
            scan_references(bytes, at, pairs, ref_size, offsets.len(), limit)?;
            let mut keys = Vec::with_capacity(count);
            for key_index in 0..count {
                if key_index % 1024 == 0 {
                    check_deadline()?;
                }
                keys.push(reference(bytes, &mut at, ref_size, offsets.len(), limit)?);
            }
            let mut values = Vec::with_capacity(count);
            for value_index in 0..count {
                if value_index % 1024 == 0 {
                    check_deadline()?;
                }
                values.push(reference(bytes, &mut at, ref_size, offsets.len(), limit)?);
            }
            BinaryNode::Dict { keys, values }
        }
        _ => return Err(format!("Unsupported binary object marker {marker:#x}")),
    })
}

fn finish_collection(kind: BinaryCollection, items: Vec<Json>) -> Json {
    let values = Arr(items);
    match kind {
        BinaryCollection::Array => values,
        BinaryCollection::OrderedSet => obj(vec![("$plist_type", s("ordered set")), ("values", values)]),
        BinaryCollection::Set => obj(vec![("$plist_type", s("set")), ("values", values)]),
    }
}

fn prepare_container(count: usize, per_entry: usize, at: usize, stride: usize, limit: usize, visits: usize) -> Result<(), String> {
    let expansions = count.checked_mul(per_entry).ok_or_else(|| format!("Property list exceeds {MAX_EXPANSIONS} object expansions"))?;
    if expansions > MAX_EXPANSIONS.saturating_sub(visits) {
        return Err(format!("Property list exceeds {MAX_EXPANSIONS} object expansions"));
    }
    let span = count.checked_mul(stride).ok_or("Object extends past the object table")?;
    let end = at.checked_add(span).ok_or("Object extends past the object table")?;
    if end > limit {
        return Err("Object extends past the object table".into());
    }
    Ok(())
}

fn scan_references(bytes: &[u8], at: usize, count: usize, width: usize, objects: usize, limit: usize) -> Result<(), String> {
    let mut cursor = at;
    for index in 0..count {
        if index % 1024 == 0 {
            check_deadline()?;
        }
        reference(bytes, &mut cursor, width, objects, limit)?;
    }
    Ok(())
}

fn binary_count(bytes: &[u8], at: &mut usize, marker: u8, limit: usize) -> Result<usize, String> {
    let nibble = marker & 0x0f;
    if nibble != 0x0f {
        return Ok(nibble as usize);
    }
    if *at >= limit {
        return Err("Object extends past the object table".into());
    }
    let int_marker = *bytes.get(*at).ok_or("Missing inline length")?;
    *at += 1;
    if int_marker >> 4 != 0x1 {
        return Err("Inline length is not an integer".into());
    }
    let power = int_marker & 0x0f;
    if power > 3 {
        return Err("Inline length is wider than 8 bytes".into());
    }
    let raw = slice(bytes, at, 1usize << power, limit)?;
    let value = be_unsigned(raw);
    if value > 16_777_216 {
        return Err("Binary object length exceeds 16777216".into());
    }
    Ok(value as usize)
}

fn reference(bytes: &[u8], at: &mut usize, width: usize, count: usize, limit: usize) -> Result<usize, String> {
    let end = at.checked_add(width).ok_or("Object extends past the object table")?;
    if end > limit {
        return Err("Object extends past the object table".into());
    }
    let wide = be_at(bytes, *at, width)?;
    *at = end;
    let value = usize::try_from(wide).map_err(|_| "Object reference is outside the object table".to_string())?;
    if value >= count {
        return Err("Object reference is outside the object table".into());
    }
    Ok(value)
}

fn signed_integer(raw: &[u8]) -> Result<Json, String> {
    if raw.is_empty() || raw.len() > 16 {
        return Err("Unsupported integer width".into());
    }
    let mut value: i128 = 0;
    for byte in raw {
        value = (value << 8) | *byte as i128;
    }
    let bits = raw.len() * 8;
    if bits < 128 && raw[0] & 0x80 != 0 {
        value |= -1i128 << bits;
    }
    Ok(if (-SAFE_INT..=SAFE_INT).contains(&value) {
        Num(value.to_string())
    } else {
        obj(vec![("$plist_type", s("integer")), ("decimal", s(&value.to_string()))])
    })
}

fn binary_real(raw: &[u8], notes: &mut Notes) -> Result<Json, String> {
    let value = if raw.len() == 4 {
        f32::from_be_bytes(raw.try_into().unwrap()) as f64
    } else {
        f64::from_be_bytes(raw.try_into().unwrap())
    };
    if value == 0.0 && value.is_sign_negative() {
        notes.negative_zero += 1;
        return Ok(obj(vec![("$plist_type", s("real")), ("value", s("-0"))]));
    }
    if !value.is_finite() {
        notes.non_finite += 1;
        let label = if value.is_nan() { "nan" } else if value.is_sign_positive() { "+infinity" } else { "-infinity" };
        return Ok(obj(vec![("$plist_type", s("real")), ("value", s(label))]));
    }
    Ok(Num(format_exact_real(value)))
}

pub fn format_exact_real(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let text = format!("{value}");
    match text.parse::<f64>() {
        Ok(parsed) if parsed.to_bits() == value.to_bits() => text,
        _ => format!("{value:?}"),
    }
}

fn binary_date(seconds: f64, notes: &mut Notes) -> Json {
    if !seconds.is_finite() {
        notes.unknown_dates += 1;
        return dated_exact(None, seconds);
    }
    // Floor keeps a negative fraction on the previous second. Truncation
    // toward zero would turn -0.5 into 2001-01-01T00:00:00.5Z.
    let whole = seconds.floor();
    let mut fraction = seconds - whole;
    if !(fraction.is_finite() && fraction >= 0.0 && fraction < 1.0) {
        fraction = 0.0;
    }
    let unix = whole + 978_307_200.0;
    let Some(unix_seconds) = exact_i64(unix) else {
        notes.unknown_dates += 1;
        return dated_exact(None, seconds);
    };
    match format_unix_seconds(unix_seconds, fraction) {
        Some(iso) => dated_exact(Some(&iso), seconds),
        None => {
            notes.unknown_dates += 1;
            dated_exact(None, seconds)
        }
    }
}

fn exact_i64(value: f64) -> Option<i64> {
    if !value.is_finite() || value.fract() != 0.0 {
        return None;
    }
    if value < i64::MIN as f64 || value >= 9_223_372_036_854_775_808.0 {
        return None;
    }
    Some(value as i64)
}

fn format_unix_seconds(unix_seconds: i64, fraction: f64) -> Option<String> {
    let days = unix_seconds.div_euclid(86_400);
    let sod = unix_seconds.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_unix_days(days)?;
    let hours = sod / 3600;
    let minutes = (sod % 3600) / 60;
    let seconds = sod % 60;
    let suffix = fraction_suffix(fraction);
    Some(format!(
        "{year}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}{suffix}Z",
        year = format_iso_year(year)
    ))
}

fn format_iso_year(year: i64) -> String {
    if (0..10_000).contains(&year) {
        format!("{year:04}")
    } else if year >= 0 {
        format!("+{year}")
    } else {
        format!("-{:04}", year.unsigned_abs())
    }
}

fn civil_from_unix_days(days: i64) -> Option<(i64, i64, i64)> {
    let z = days.checked_add(719_468)?;
    let era = if z >= 0 { z / 146_097 } else { z.checked_sub(146_096)? / 146_097 };
    let doe_signed = z.checked_sub(era.checked_mul(146_097)?)?;
    if !(0..=146_096).contains(&doe_signed) {
        return None;
    }
    let doe = doe_signed as u64;
    let yoe_num = doe.checked_sub(doe / 1460)?.checked_add(doe / 36524)?.checked_sub(doe / 146096)?;
    let yoe = yoe_num / 365;
    if yoe > 399 {
        return None;
    }
    let y = (yoe as i64).checked_add(era.checked_mul(400)?)?;
    let doy = doe.checked_sub(365 * yoe + yoe / 4 - yoe / 100)?;
    let mp = (5 * doy + 2) / 153;
    if mp > 11 {
        return None;
    }
    let day = doy.checked_sub((153 * mp + 2) / 5)?.checked_add(1)? as i64;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as i64;
    let year = if month <= 2 { y.checked_add(1)? } else { y };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((year, month, day))
}

fn fraction_suffix(fraction: f64) -> String {
    if !(fraction.is_finite() && fraction > 0.0 && fraction < 1.0) {
        return String::new();
    }
    let digits = fractional_digits(fraction);
    if digits.is_empty() {
        String::new()
    } else {
        format!(".{digits}")
    }
}

fn fractional_digits(fraction: f64) -> String {
    let spelled = format_exact_real(fraction);
    if let Some(digits) = expand_fraction_digits(&spelled) {
        if let Some(matched) = matching_fraction_digits(fraction, &digits) {
            return matched;
        }
    }
    let mut precision = 17usize;
    let mut fallback = String::new();
    while precision <= 400 {
        let rendered = format!("{fraction:.precision$}");
        let Some((_, digits)) = rendered.split_once('.') else {
            precision += 1;
            continue;
        };
        if let Some(matched) = matching_fraction_digits(fraction, digits) {
            return matched;
        }
        let trimmed = digits.trim_end_matches('0');
        if !trimmed.is_empty() {
            fallback = trimmed.to_string();
        }
        precision += 1;
    }
    fallback
}

fn matching_fraction_digits(fraction: f64, digits: &str) -> Option<String> {
    let trimmed = digits.trim_end_matches('0');
    if trimmed.is_empty() || !trimmed.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let candidate = if fraction_digits_match(fraction, trimmed) {
        trimmed
    } else if fraction_digits_match(fraction, digits) {
        digits
    } else {
        return None;
    };
    Some(candidate.to_string())
}

fn fraction_digits_match(fraction: f64, digits: &str) -> bool {
    format!("0.{digits}")
        .parse::<f64>()
        .ok()
        .is_some_and(|parsed| parsed.to_bits() == fraction.to_bits())
}

fn expand_fraction_digits(text: &str) -> Option<String> {
    let (coeff, exp) = if let Some((coeff, exp)) = split_scientific(text) {
        (coeff, exp.parse::<i32>().ok()?)
    } else if let Some(rest) = text.strip_prefix("0.") {
        return Some(rest.to_string());
    } else {
        return None;
    };
    let coeff = coeff.strip_prefix('+').unwrap_or(coeff);
    if coeff.starts_with('-') {
        return None;
    }
    let (ip, fp) = match coeff.split_once('.') {
        Some((ip, fp)) => (ip, fp),
        None => (coeff, ""),
    };
    if ip.is_empty() || !ip.chars().all(|ch| ch.is_ascii_digit()) || !fp.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let scale = exp.checked_sub(fp.len() as i32)?;
    if scale >= 0 {
        return None;
    }
    let places = (-scale) as usize;
    let digits = format!("{ip}{fp}");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() || places < significant.len() {
        return None;
    }
    let mut digits = "0".repeat(places - significant.len());
    digits.push_str(significant);
    Some(digits)
}

fn split_scientific(text: &str) -> Option<(&str, &str)> {
    let pos = text.rfind(['e', 'E'])?;
    if pos == 0 {
        return None;
    }
    Some((&text[..pos], &text[pos + 1..]))
}

fn unix_millis(millis: i64) -> String {
    let seconds = millis.div_euclid(1000);
    let ms = millis.rem_euclid(1000);
    match format_unix_seconds(seconds, 0.0) {
        Some(stamp) => {
            let stem = stamp.trim_end_matches('Z');
            format!("{stem}.{ms:03}Z")
        }
        None => format!("unrepresentable:{millis}"),
    }
}

fn xml_version_syntax(version: &str) -> bool {
    let bytes = version.as_bytes();
    bytes.len() >= 3 && bytes.starts_with(b"1.") && bytes[2..].iter().all(|byte| byte.is_ascii_digit())
}

fn encoding_syntax(encoding: &str) -> bool {
    let mut chars = encoding.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-')
}

fn ensure_ascii_bytes(raw: &[u8]) -> Result<(), String> {
    for (index, byte) in raw.iter().enumerate() {
        if index % 16384 == 0 {
            check_deadline()?;
        }
        if !byte.is_ascii() {
            return Err("Binary ASCII string contains a non-ASCII byte".into());
        }
    }
    Ok(())
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn slice<'a>(bytes: &'a [u8], at: &mut usize, width: usize, limit: usize) -> Result<&'a [u8], String> {
    let end = at.checked_add(width).ok_or("Object extends past the object table")?;
    if end > limit {
        return Err("Object extends past the object table".into());
    }
    let raw = bytes.get(*at..end).ok_or("Object extends past the object table")?;
    *at = end;
    Ok(raw)
}

fn be_at(bytes: &[u8], offset: usize, width: usize) -> Result<u128, String> {
    let end = offset.checked_add(width).ok_or("Truncated integer")?;
    let raw = bytes.get(offset..end).ok_or("Truncated integer")?;
    Ok(be_unsigned(raw))
}

fn be_unsigned(raw: &[u8]) -> u128 {
    let mut value = 0u128;
    for byte in raw {
        value = (value << 8) | *byte as u128;
    }
    value
}

pub fn encode_base64(bytes: &[u8]) -> String {
    encode_base64_inner(bytes, false).expect("base64 encoding does not fail when uninterrupted")
}

fn encode_base64_limited(bytes: &[u8]) -> Result<String, String> {
    encode_base64_inner(bytes, true)
}

fn encode_base64_inner(bytes: &[u8], interruptible: bool) -> Result<String, String> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    let mut groups = 0usize;
    while index + 3 <= bytes.len() {
        if interruptible && groups % 16384 == 0 {
            check_deadline()?;
        }
        groups += 1;
        let n = ((bytes[index] as u32) << 16) | ((bytes[index + 1] as u32) << 8) | bytes[index + 2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        index += 3;
    }
    if index < bytes.len() {
        let remain = bytes.len() - index;
        let mut n = (bytes[index] as u32) << 16;
        if remain == 2 {
            n |= (bytes[index + 1] as u32) << 8;
        }
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if remain == 2 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        } else {
            out.push('=');
            out.push('=');
        }
    }
    Ok(out)
}

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Result<u8, String> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("Invalid base64".into()),
        }
    }
    let mut filtered = Vec::new();
    for (index, byte) in text.bytes().enumerate() {
        if index % 16384 == 0 {
            check_deadline()?;
        }
        if !byte.is_ascii_whitespace() {
            filtered.push(byte);
        }
    }
    if filtered.len() % 4 != 0 {
        return Err("Invalid base64 length".into());
    }
    let mut out = Vec::new();
    let chunks = filtered.len() / 4;
    for (index, chunk) in filtered.chunks(4).enumerate() {
        if index % 1024 == 0 {
            check_deadline()?;
        }
        let pad = chunk.iter().filter(|byte| **byte == b'=').count();
        if pad > 2 || chunk[..4 - pad].contains(&b'=') || (pad > 0 && index + 1 != chunks) {
            return Err("Invalid base64 padding".into());
        }
        let mut n = 0u32;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'=' {
                continue;
            }
            n |= (value(*byte)? as u32) << (18 - 6 * index);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad == 0 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(TABLE[(byte >> 4) as usize] as char);
        out.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    out
}

struct Sha256 {
    state: [u32; 8],
    length: u64,
    block: [u8; 64],
    used: usize,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            length: 0,
            block: [0; 64],
            used: 0,
        }
    }

    fn hash(data: &[u8]) -> [u8; 32] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finish()
    }

    fn hash_interruptible(data: &[u8]) -> Result<[u8; 32], String> {
        let mut hasher = Self::new();
        for chunk in data.chunks(16384) {
            check_deadline()?;
            hasher.update(chunk);
        }
        Ok(hasher.finish())
    }

    fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.saturating_add(data.len() as u64);
        if self.used > 0 {
            let need = 64 - self.used;
            let take = need.min(data.len());
            self.block[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                let block = self.block;
                self.compress(&block);
                self.used = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = self.length.saturating_mul(8);
        self.update(&[0x80]);
        if self.used > 56 {
            let fill = 64 - self.used;
            self.update(&vec![0u8; fill]);
        }
        let fill = 56 - self.used;
        let mut tail = vec![0u8; fill];
        tail.extend(bits.to_be_bytes());
        self.update(&tail);
        let mut out = [0u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut words = [0u32; 64];
        for index in 0..16 {
            words[index] = u32::from_be_bytes(block[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[index]).wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}
