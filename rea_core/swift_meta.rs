//! Swift type-metadata classification and nominal descriptor decoding.
#![allow(dead_code)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::demangle::{allow_keys, expect_object, is_swift_mangled_name, opt_array, opt_str, opt_u64};
use crate::objc_meta::{hex_addr, load_image, sha256_hex, LoadedImage, SectionRef};
use crate::Json;

pub const TOOLS: &[&str] = &["analyze_swift_types"];

const DEFAULT_INPUT: u64 = 64 * 1024 * 1024;
const MAX_INPUT: u64 = 1024 * 1024 * 1024;
const DEFAULT_RECORDS: u64 = 5_000;
const MAX_RECORDS: u64 = 20_000;
const RECORD_STRIDE: u64 = 4;
const CONTEXT_WALK_LIMIT: usize = 8;
const IDENTIFIER_TEXT_LIMIT: usize = 1024;
const MAX_IDENTIFIER_WORDS: usize = 26;
const CONTEXT_KIND_MODULE: u32 = 0;
const CONTEXT_KIND_EXTENSION: u32 = 1;
const CONTEXT_KIND_ANONYMOUS: u32 = 2;
const CONTEXT_KIND_PROTOCOL: u32 = 3;
const CONTEXT_KIND_OPAQUE: u32 = 4;
const CONTEXT_KIND_CLASS: u32 = 16;
const CONTEXT_KIND_STRUCT: u32 = 17;
const CONTEXT_KIND_ENUM: u32 = 18;
const CONTEXT_KIND_TYPE_LAST: u32 = 31;
const CATEGORIES: &[&str] = &["classes", "structs", "enums", "protocols", "extensions", "other"];
const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 30_000;
const COMMAND_TIMEOUT_MAX: u64 = 2_147_483_647;

thread_local! {
    static COMMAND_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

struct DeadlineGuard {
    armed: bool,
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        if self.armed {
            COMMAND_DEADLINE.with(|slot| slot.set(None));
        }
    }
}

fn arm_deadline(timeout_ms: u64) -> Result<DeadlineGuard, String> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(timeout_ms))
        .ok_or_else(|| "native_command_timeout_ms is too large".to_string())?;
    COMMAND_DEADLINE.with(|slot| slot.set(Some(deadline)));
    Ok(DeadlineGuard { armed: true })
}

fn arm_expired_deadline() -> DeadlineGuard {
    COMMAND_DEADLINE.with(|slot| slot.set(Some(Instant::now())));
    DeadlineGuard { armed: true }
}

fn check_deadline() -> Result<(), String> {
    COMMAND_DEADLINE.with(|slot| match slot.get() {
        Some(deadline) if Instant::now() >= deadline => {
            Err("inspection deadline elapsed before the image read finished".into())
        }
        _ => Ok(()),
    })
}

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "analyze_swift_types" => analyze_swift_types(args),
        other => Err(format!("Unknown tool {other}")),
    }
}

struct Classified {
    category: Option<&'static str>,
    protocol: bool,
}

pub fn is_swift_symbol_name(name: &str) -> bool {
    is_swift_mangled_name(name) || classify(name).is_some()
}

pub fn protocol_identity(name: &str) -> bool {
    classify(name).is_some_and(|item| item.protocol)
}

fn classify(name: &str) -> Option<Classified> {
    let prefix_len = if name.starts_with("_$s") || name.starts_with("_$S") || name.starts_with("_T0") {
        if name.starts_with("_T0") { 3 } else { 3 }
    } else if name.starts_with("$s") || name.starts_with("$S") {
        2
    } else if name.starts_with("_Tt") {
        let category = match name {
            value if value.starts_with("_TtC") => Some("classes"),
            value if value.starts_with("_TtV") => Some("structs"),
            value if value.starts_with("_TtO") => Some("enums"),
            value if value.starts_with("_TtP") => Some("protocols"),
            value if value.starts_with("_TtE") => Some("extensions"),
            _ => None,
        };
        return Some(Classified { category, protocol: name.starts_with("_TtP") });
    } else {
        return None;
    };
    let mangling = &name[prefix_len..];
    let mut words = Vec::new();
    let mut offset = match decode_identifier(mangling, 0, &mut words) {
        Some((_, end)) => end,
        None => return Some(Classified { category: None, protocol: false }),
    };
    let mut category = None;
    let mut protocol = false;
    let steps = mangling.len().saturating_add(1);
    for _ in 0..steps {
        if check_deadline().is_err() {
            return Some(Classified { category: None, protocol: false });
        }
        let saved_words = words.len();
        let Some((_, end)) = decode_identifier(mangling, offset, &mut words) else {
            words.truncate(saved_words);
            let tail = str_suffix(mangling, offset).unwrap_or("");
            protocol = category == Some("protocols") && tail == "Mp";
            if tail.starts_with('0') || tail.starts_with("AA") {
                category = None;
            }
            break;
        };
        let kind_offset = file_private_end(mangling, end, &mut words).unwrap_or(end);
        let kind = mangling.as_bytes().get(kind_offset).copied();
        let nominal = match kind {
            Some(b'C') => Some("classes"),
            Some(b'V') => Some("structs"),
            Some(b'O') => Some("enums"),
            Some(b'P') => Some("protocols"),
            _ => None,
        };
        if nominal.is_none() {
            let tail = str_suffix(mangling, kind_offset).unwrap_or("");
            if tail == "Mp" {
                category = Some("protocols");
                protocol = true;
            } else if kind == Some(b'E') && category.is_some() {
                category = Some("extensions");
            }
            break;
        }
        category = nominal;
        offset = match kind_offset.checked_add(1) {
            Some(next) if next <= mangling.len() => next,
            _ => break,
        };
    }
    Some(Classified { category, protocol })
}

fn str_suffix(text: &str, offset: usize) -> Option<&str> {
    if offset <= text.len() && text.is_char_boundary(offset) {
        Some(&text[offset..])
    } else {
        None
    }
}

fn str_slice(text: &str, start: usize, end: usize) -> Option<&str> {
    if start <= end && end <= text.len() && text.is_char_boundary(start) && text.is_char_boundary(end) {
        Some(&text[start..end])
    } else {
        None
    }
}

fn read_plain_identifier(mangling: &str, offset: usize) -> Option<(&str, usize)> {
    let bytes = mangling.as_bytes();
    if offset >= bytes.len() || !mangling.is_char_boundary(offset) || !bytes[offset].is_ascii_digit() || bytes[offset] == b'0' {
        return None;
    }
    let mut index = offset;
    let mut length = 0usize;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        if check_deadline().is_err() {
            return None;
        }
        if index - offset >= 9 {
            return None;
        }
        length = length.checked_mul(10)?.checked_add((bytes[index] - b'0') as usize)?;
        index = index.checked_add(1)?;
    }
    let end = index.checked_add(length)?;
    let text = str_slice(mangling, index, end)?;
    if !identifier_text_ok(text) {
        return None;
    }
    Some((text, end))
}

fn decode_identifier(mangling: &str, offset: usize, words: &mut Vec<String>) -> Option<(String, usize)> {
    let bytes = mangling.as_bytes();
    if offset >= bytes.len() || !bytes[offset].is_ascii_digit() {
        return None;
    }
    if bytes[offset] != b'0' {
        let (text, end) = read_plain_identifier(mangling, offset)?;
        record_words(text, words);
        return Some((text.to_string(), end));
    }
    let next = offset.checked_add(1)?;
    if bytes.get(next) == Some(&b'0') {
        return decode_punycode_identifier(mangling, next.checked_add(1)?, words);
    }
    let saved = words.len();
    match decode_word_substituted_identifier(mangling, next, words) {
        Some(decoded) => Some(decoded),
        None => {
            words.truncate(saved);
            None
        }
    }
}

fn decode_punycode_identifier(mangling: &str, offset: usize, words: &mut Vec<String>) -> Option<(String, usize)> {
    let bytes = mangling.as_bytes();
    if offset >= bytes.len() || !bytes[offset].is_ascii_digit() || bytes[offset] == b'0' {
        return None;
    }
    let mut index = offset;
    let mut length = 0usize;
    let mut digits = 0usize;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        if check_deadline().is_err() {
            return None;
        }
        digits = digits.checked_add(1)?;
        if digits > 9 {
            return None;
        }
        length = length.checked_mul(10)?.checked_add((bytes[index] - b'0') as usize)?;
        index = index.checked_add(1)?;
    }
    if length == 0 || length > IDENTIFIER_TEXT_LIMIT {
        return None;
    }
    if bytes.get(index) == Some(&b'_') {
        index = index.checked_add(1)?;
    }
    let end = index.checked_add(length)?;
    if end > bytes.len() || !mangling.is_char_boundary(index) || !mangling.is_char_boundary(end) {
        return None;
    }
    let text = decode_punycode_payload(&bytes[index..end])?;
    if !decoded_identifier_ok(&text) {
        return None;
    }
    record_words(&text, words);
    Some((text, end))
}

fn decoded_identifier_ok(text: &str) -> bool {
    if text.len() > IDENTIFIER_TEXT_LIMIT {
        return false;
    }
    let mut chars = text.chars();
    match chars.next() {
        Some(first) if first.is_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '$')
}

fn decode_punycode_payload(raw: &[u8]) -> Option<String> {
    let (basic, mut encoded) = punycode_sections(raw)?;
    let mut output = Vec::new();
    for byte in basic {
        if !byte.is_ascii() {
            return None;
        }
        output.push(u32::from(*byte));
        if output.len() > IDENTIFIER_TEXT_LIMIT {
            return None;
        }
    }
    let mut n: u32 = 128;
    let mut index: u32 = 0;
    let mut bias: u32 = 72;
    while !encoded.is_empty() {
        if check_deadline().is_err() {
            return None;
        }
        let old = index;
        let mut weight: u32 = 1;
        let mut k: u32 = 36;
        loop {
            if check_deadline().is_err() {
                return None;
            }
            let digit = punycode_digit(*encoded.first()?)?;
            encoded = &encoded[1..];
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
            weight = weight.checked_mul(36u32.checked_sub(threshold)?)?;
            k = k.checked_add(36)?;
        }
        let points = u32::try_from(output.len()).ok()?.checked_add(1)?;
        bias = punycode_adapt(index.checked_sub(old)?, points, old == 0)?;
        n = n.checked_add(index / points)?;
        index %= points;
        if n > 0x10FFFF || (0xD800..=0xDFFF).contains(&n) {
            return None;
        }
        let at = usize::try_from(index).ok()?;
        if at > output.len() {
            return None;
        }
        output.insert(at, n);
        index = index.checked_add(1)?;
        if output.len() > IDENTIFIER_TEXT_LIMIT {
            return None;
        }
    }
    let mut decoded = String::new();
    for scalar in output {
        let ch = char::from_u32(scalar)?;
        decoded.push(ch);
        if decoded.len() > IDENTIFIER_TEXT_LIMIT {
            return None;
        }
    }
    if decoded.is_empty() { None } else { Some(decoded) }
}

fn punycode_sections(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if raw.len() > IDENTIFIER_TEXT_LIMIT {
        return None;
    }
    let mut cursor = raw.len();
    let mut steps = 0usize;
    while cursor > 0 {
        if check_deadline().is_err() {
            return None;
        }
        steps = steps.checked_add(1)?;
        if steps > IDENTIFIER_TEXT_LIMIT {
            return None;
        }
        cursor -= 1;
        if raw[cursor] == b'_' {
            let next = cursor.checked_add(1)?;
            return punycode_basic(&raw[..cursor], &raw[next..]);
        }
    }
    punycode_basic(raw, &[])
}

fn punycode_basic<'a>(basic: &'a [u8], encoded: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    if basic.len() > IDENTIFIER_TEXT_LIMIT || basic.iter().any(|byte| !byte.is_ascii()) {
        return None;
    }
    Some((basic, encoded))
}

fn punycode_digit(byte: u8) -> Option<u32> {
    match byte {
        b'a'..=b'z' => Some(u32::from(byte - b'a')),
        b'A'..=b'J' => Some(u32::from(byte - b'A') + 26),
        _ => None,
    }
}

fn punycode_adapt(mut delta: u32, points: u32, first: bool) -> Option<u32> {
    if points == 0 {
        return None;
    }
    delta = if first { delta / 700 } else { delta / 2 };
    delta = delta.checked_add(delta / points)?;
    let mut k = 0u32;
    let mut spins = 0u32;
    while delta > ((36 - 1) * 26) / 2 {
        if check_deadline().is_err() {
            return None;
        }
        spins = spins.checked_add(1)?;
        if spins > 16 {
            return None;
        }
        delta /= 36 - 1;
        k = k.checked_add(36)?;
    }
    let scaled = (36u32).checked_mul(delta)?;
    Some(k + scaled / (delta + 38))
}

fn decode_word_substituted_identifier(mangling: &str, mut index: usize, words: &mut Vec<String>) -> Option<(String, usize)> {
    let bytes = mangling.as_bytes();
    let mut result = String::new();
    let mut substituting = true;
    let steps = bytes.len().saturating_add(1);
    for _ in 0..steps {
        if check_deadline().is_err() {
            return None;
        }
        while substituting {
            let Some(byte) = bytes.get(index).copied() else { break };
            if !byte.is_ascii_alphabetic() {
                break;
            }
            let word_index = if byte.is_ascii_lowercase() {
                usize::from(byte - b'a')
            } else {
                substituting = false;
                usize::from(byte - b'A')
            };
            let word = words.get(word_index)?;
            if result.len().saturating_add(word.len()) > IDENTIFIER_TEXT_LIMIT {
                return None;
            }
            result.push_str(word);
            index = index.checked_add(1)?;
            if !substituting {
                break;
            }
        }
        if bytes.get(index) == Some(&b'0') {
            index = index.checked_add(1)?;
            break;
        }
        if !substituting || index >= bytes.len() || !bytes[index].is_ascii_digit() {
            break;
        }
        let (chunk, next) = read_plain_identifier(mangling, index)?;
        if result.len().saturating_add(chunk.len()) > IDENTIFIER_TEXT_LIMIT {
            return None;
        }
        record_words(chunk, words);
        result.push_str(chunk);
        index = next;
    }
    if result.is_empty() || !identifier_text_ok(&result) {
        None
    } else {
        Some((result, index))
    }
}

fn identifier_text_ok(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.first().map(|byte| byte.is_ascii_alphabetic() || *byte == b'_') != Some(true) {
        return false;
    }
    bytes[1..].iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'$')
}

fn record_words(text: &str, words: &mut Vec<String>) {
    if !text.is_ascii() {
        if text.chars().count() >= 2 && words.len() < MAX_IDENTIFIER_WORDS && text.len() <= IDENTIFIER_TEXT_LIMIT {
            words.push(text.to_string());
        }
        return;
    }
    let bytes = text.as_bytes();
    let mut start = None;
    for index in 0..=bytes.len() {
        let current = if index < bytes.len() { bytes[index] } else { 0 };
        if let Some(from) = start {
            if word_ends(current, bytes[index - 1]) {
                if index - from >= 2 && words.len() < MAX_IDENTIFIER_WORDS {
                    words.push(text[from..index].to_string());
                }
                start = None;
            }
        }
        if start.is_none() && current.is_ascii_alphanumeric() {
            start = Some(index);
        }
    }
}

fn word_ends(current: u8, previous: u8) -> bool {
    if !current.is_ascii_alphanumeric() {
        return true;
    }
    current.is_ascii_uppercase() && !previous.is_ascii_uppercase()
}

fn file_private_end(mangling: &str, offset: usize, words: &mut Vec<String>) -> Option<usize> {
    let saved = words.len();
    let end = match decode_identifier(mangling, offset, words) {
        Some((_, end)) => end,
        None => return None,
    };
    let Some(tail) = str_suffix(mangling, end) else {
        words.truncate(saved);
        return None;
    };
    if tail.starts_with("LL") {
        end.checked_add(2)
    } else {
        words.truncate(saved);
        None
    }
}

fn analyze_swift_types(args: &Json) -> Result<Json, String> {
    let map = expect_object(args)?;
    allow_keys(
        map,
        &[
            "category",
            "pattern",
            "procedures",
            "symbols",
            "path",
            "max_input_bytes",
            "max_records",
            "architecture",
            "native_command_timeout_ms",
        ],
    )?;
    let timeout_ms = opt_u64(map, "native_command_timeout_ms", 1, COMMAND_TIMEOUT_MAX)?.unwrap_or(DEFAULT_COMMAND_TIMEOUT_MS);
    let _deadline = arm_deadline(timeout_ms)?;
    let filter = opt_str(map, "category")?;
    if let Some(filter) = filter {
        if !CATEGORIES.contains(&filter) {
            return Err("category must be classes, structs, enums, protocols, extensions, or other".into());
        }
    }
    let pattern = opt_str(map, "pattern")?;
    let max_input = opt_u64(map, "max_input_bytes", 1, MAX_INPUT)?.unwrap_or(DEFAULT_INPUT);
    let max_records = opt_u64(map, "max_records", 1, MAX_RECORDS)?.unwrap_or(DEFAULT_RECORDS) as usize;
    let document = opt_str(map, "path")?;
    let (procedures, symbols, mut limitations, image_facts) = if let Some(items) = opt_array(map, "procedures")? {
        let symbols = match opt_array(map, "symbols")? {
            Some(items) => parse_rows(items)?,
            None => Vec::new(),
        };
        let (facts, notes) = match document {
            Some(path) => {
                let loaded = decode_document(path, map, max_input, max_records)?;
                let notes = symbol_notes(&loaded, false);
                (Some(attachment(loaded)), notes)
            }
            None => (None, Vec::new()),
        };
        (parse_rows(items)?, symbols, notes, facts)
    } else if let Some(path) = document {
        let loaded = decode_document(path, map, max_input, max_records)?;
        let notes = symbol_notes(&loaded, true);
        let symbol_table = symbol_table_json(&loaded);
        let LoadedDocument { procedures, symbols, facts, admission, .. } = loaded;
        (
            procedures,
            symbols,
            notes,
            Some(ImageAttachment { facts, admission, symbol_table }),
        )
    } else {
        return Err("No open document was supplied".into());
    };
    limitations.insert(
        0,
        "Identification uses Swift mangled procedure names or same-address symbol aliases. Demangled names without retained Swift manglings cannot be identified. Counts deduplicate procedure names, not source declarations.".to_string(),
    );
    let mut result = categorize(&procedures, &symbols, filter, pattern, &mut limitations)?;
    if let Some(bundle) = image_facts {
        limitations.push(
            "Nominal type records and protocol conformances are decoded from the open document. The category filter selects procedure groups and nominal declarations. The pattern selects names in those groups, declarations, and conformances.".to_string(),
        );
        if let Json::Obj(fields) = &mut result {
            if let Some(Json::Arr(items)) = fields.get_mut("limitations") {
                items.clear();
                items.extend(limitations.iter().map(|text| s(text)));
            }
            fields.insert(
                "declarations".into(),
                Json::Arr(bundle.facts.decls.into_iter().filter(|item| keep_decl(item, filter, pattern)).collect()),
            );
            fields.insert(
                "conformances".into(),
                Json::Arr(bundle.facts.conformances.into_iter().filter(|item| keep_conformance(item, pattern)).collect()),
            );
            fields.insert("relative_pointers".into(), Json::Arr(bundle.facts.relative_pointers));
            fields.insert("coverage".into(), Json::Arr(bundle.facts.coverage));
            fields.insert("input_admission".into(), bundle.admission);
            fields.insert("symbol_table".into(), bundle.symbol_table);
        }
    }
    check_deadline()?;
    Ok(result)
}

struct ImageAttachment {
    facts: SwiftFacts,
    admission: Json,
    symbol_table: Json,
}

struct LoadedDocument {
    procedures: Vec<Row>,
    symbols: Vec<Row>,
    image_symbols_empty: bool,
    symbols_truncated: bool,
    facts: SwiftFacts,
    admission: Json,
}

fn attachment(loaded: LoadedDocument) -> ImageAttachment {
    let symbol_table = symbol_table_json(&loaded);
    ImageAttachment { facts: loaded.facts, admission: loaded.admission, symbol_table }
}

fn symbol_notes(loaded: &LoadedDocument, categories_from_image: bool) -> Vec<String> {
    let mut note = Vec::new();
    if loaded.symbols_truncated {
        note.push(if categories_from_image {
            "The image symbol table was truncated at the loader cap. Category results are partial and omit symbols past that cap.".to_string()
        } else {
            "The image symbol table was truncated at the loader cap.".to_string()
        });
    } else if categories_from_image && loaded.image_symbols_empty {
        note.push("The image symbol table did not yield procedure names.".to_string());
    }
    note
}

fn symbol_table_json(loaded: &LoadedDocument) -> Json {
    let (status, reason) = if loaded.symbols_truncated {
        ("partial", Some("symbol_table_truncated"))
    } else if loaded.image_symbols_empty {
        ("unsupported", Some("symbol_table_empty"))
    } else {
        ("complete", None)
    };
    obj(vec![
        ("status", s(status)),
        ("reason", reason.map(s).unwrap_or(Json::Null)),
        ("retained_symbols", n(loaded.symbols.len() as u64)),
    ])
}

fn decode_document(path: &str, map: &BTreeMap<String, Json>, max_input: u64, max_records: usize) -> Result<LoadedDocument, String> {
    check_deadline()?;
    let bytes = read_capped(path, max_input)?;
    check_deadline()?;
    let image = load_image(&bytes, opt_str(map, "architecture")?)?;
    let procedures = image
        .symbols
        .iter()
        .filter(|symbol| symbol.defined)
        .map(|symbol| Row { address: hex_addr(symbol.address), name: symbol.name.clone() })
        .collect::<Vec<_>>();
    let symbols = image
        .symbols
        .iter()
        .map(|symbol| Row { address: hex_addr(symbol.address), name: symbol.name.clone() })
        .collect::<Vec<_>>();
    let mut used = 0usize;
    let facts = decode_image(&bytes, &image, path, &sha256_hex(&bytes), max_records, &mut used);
    check_deadline()?;
    let admission = obj(vec![
        ("maximum_bytes", n(max_input)),
        ("source", s(if map.get("max_input_bytes").is_some() { "caller" } else { "default" })),
        ("retained_bytes", n(bytes.len() as u64)),
    ]);
    Ok(LoadedDocument {
        image_symbols_empty: image.symbols.is_empty(),
        symbols_truncated: image.symbols_truncated,
        procedures,
        symbols,
        facts,
        admission,
    })
}

fn read_capped(path: &str, max_input: u64) -> Result<Vec<u8>, String> {
    check_deadline()?;
    if path.is_empty() || path.contains('\0') {
        return Err("Image path is empty".into());
    }
    let candidate = Path::new(path);
    reject_non_regular(candidate)?;
    let mut file = open_unblocked(candidate)?;
    if !opened_is_regular(&file)? {
        return Err("Image path is not a regular file".into());
    }
    let meta = file.metadata().map_err(|error| format!("Cannot read image: {error}"))?;
    if meta.len() > max_input {
        return Err(format!("Image is {} bytes, above the {max_input} byte read budget", meta.len()));
    }
    read_limited(&mut file, max_input)
}

fn reject_non_regular(candidate: &Path) -> Result<(), String> {
    let linked = std::fs::symlink_metadata(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
    if linked.file_type().is_symlink() {
        let target = std::fs::canonicalize(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
        let target_meta = std::fs::metadata(&target).map_err(|error| format!("Cannot read image: {error}"))?;
        if !is_regular_file(&target_meta.file_type()) {
            return Err("Image path is not a regular file".into());
        }
    } else if !is_regular_file(&linked.file_type()) {
        return Err("Image path is not a regular file".into());
    }
    let meta = std::fs::metadata(candidate).map_err(|error| format!("Cannot read image: {error}"))?;
    if !is_regular_file(&meta.file_type()) {
        return Err("Image path is not a regular file".into());
    }
    Ok(())
}

fn is_regular_file(kind: &std::fs::FileType) -> bool {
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

fn open_unblocked(path: &Path) -> Result<File, String> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        const O_NONBLOCK: i32 = if cfg!(any(target_os = "linux", target_os = "android")) { 0o4000 } else { 4 };
        return OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(path)
            .map_err(|error| format!("Cannot read image: {error}"));
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|error| format!("Cannot read image: {error}"))
    }
}

fn opened_is_regular(file: &File) -> Result<bool, String> {
    let meta = file.metadata().map_err(|error| format!("Cannot read image: {error}"))?;
    if !is_regular_file(&meta.file_type()) {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        Ok(windows_disk_file(file))
    }
    #[cfg(not(windows))]
    {
        Ok(true)
    }
}

#[cfg(windows)]
fn windows_disk_file(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileType(handle: *mut std::ffi::c_void) -> u32;
    }
    const FILE_TYPE_DISK: u32 = 1;
    unsafe { GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK }
}

fn read_limited(source: &mut impl Read, max_input: u64) -> Result<Vec<u8>, String> {
    let mut retained = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        check_deadline()?;
        let count = match source.read(&mut chunk) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock || error.kind() == std::io::ErrorKind::TimedOut => {
                return Err("Image path is not a regular file".into());
            }
            Err(error) => return Err(format!("Cannot read image: {error}")),
        };
        if count == 0 {
            break;
        }
        let next = (retained.len() as u64)
            .checked_add(count as u64)
            .ok_or_else(|| "Image length overflows".to_string())?;
        if next > max_input {
            return Err(format!("Image exceeds the {max_input} byte read budget"));
        }
        retained.extend_from_slice(&chunk[..count]);
    }
    Ok(retained)
}

fn keep_decl(item: &Json, filter: Option<&str>, pattern: Option<&str>) -> bool {
    let Json::Obj(map) = item else { return false };
    if let Some(filter) = filter {
        let kind = match map.get("kind") {
            Some(Json::Str(value)) => value.as_str(),
            _ => return false,
        };
        let bucket = match kind {
            "class" => "classes",
            "struct" => "structs",
            "enum" => "enums",
            _ => "other",
        };
        if bucket != filter {
            return false;
        }
    }
    if let Some(pattern) = pattern {
        let name = json_str(map.get("name"));
        let qualified = json_str(map.get("qualified_name"));
        if !name.contains(pattern) && !qualified.contains(pattern) {
            return false;
        }
    }
    true
}

fn keep_conformance(item: &Json, pattern: Option<&str>) -> bool {
    let Some(pattern) = pattern else { return true };
    let Json::Obj(map) = item else { return false };
    let protocol = json_str(map.get("protocol_name"));
    let reference = map.get("type_reference");
    let name = match reference {
        Some(Json::Obj(fields)) => json_str(fields.get("name")),
        _ => "",
    };
    let qualified = match reference {
        Some(Json::Obj(fields)) => json_str(fields.get("qualified_name")),
        _ => "",
    };
    protocol.contains(pattern) || name.contains(pattern) || qualified.contains(pattern)
}

fn json_str(value: Option<&Json>) -> &str {
    match value {
        Some(Json::Str(text)) => text.as_str(),
        _ => "",
    }
}

struct Row {
    address: String,
    name: String,
}

fn parse_rows(items: &[Json]) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for item in items {
        check_deadline()?;
        let Json::Obj(map) = item else {
            return Err("Each procedure or symbol row must be an object".into());
        };
        allow_keys(map, &["address", "name", "objc_class_label"])?;
        let address = opt_str(map, "address")?.ok_or("Missing address")?;
        let name = opt_str(map, "name")?.ok_or("Missing name")?;
        if address.is_empty() || name.is_empty() {
            return Err("Procedure rows require a non-empty address and name".into());
        }
        rows.push(Row { address: address.to_string(), name: name.to_string() });
    }
    Ok(rows)
}

fn categorize(procedures: &[Row], symbols: &[Row], filter: Option<&str>, pattern: Option<&str>, limitations: &mut Vec<String>) -> Result<Json, String> {
    check_deadline()?;
    let mut groups: BTreeMap<&'static str, Vec<Json>> = CATEGORIES.iter().map(|name| (*name, Vec::new())).collect();
    let mut aliases: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for symbol in symbols {
        check_deadline()?;
        if is_swift_symbol_name(&symbol.name) {
            aliases.entry(symbol.address.as_str()).or_default().push(symbol.name.as_str());
        }
    }
    let mut seen = BTreeSet::new();
    let mut unclassified_names = BTreeSet::new();
    let mut unclassified = Vec::new();
    for entry in procedures {
        check_deadline()?;
        if seen.contains(&entry.name) {
            continue;
        }
        let mut mangled = Vec::new();
        if is_swift_symbol_name(&entry.name) {
            mangled.push(entry.name.as_str());
        }
        if let Some(extra) = aliases.get(entry.address.as_str()) {
            for name in extra {
                if !mangled.contains(name) {
                    mangled.push(name);
                }
            }
        }
        if mangled.is_empty() {
            continue;
        }
        if let Some(pattern) = pattern {
            if !std::iter::once(entry.name.as_str()).chain(mangled.iter().copied()).any(|name| name.contains(pattern)) {
                continue;
            }
        }
        let mut kinds = BTreeSet::new();
        for name in &mangled {
            if let Some(category) = classify(name).and_then(|item| item.category) {
                kinds.insert(category);
            }
        }
        let category = if kinds.len() == 1 { kinds.iter().copied().next() } else { None };
        let item = obj(vec![
            ("address", s(&entry.address)),
            ("name", s(&entry.name)),
            ("mangled_names", Json::Arr(mangled.iter().copied().map(s).collect())),
        ]);
        if category.is_none() && unclassified_names.insert(entry.name.clone()) {
            let mut row = item.clone();
            if let Json::Obj(map) = &mut row {
                map.insert(
                    "reason".into(),
                    s(if kinds.len() > 1 { "conflicting_categories" } else { "category_not_decoded" }),
                );
            }
            unclassified.push(row);
        }
        let bucket = category.unwrap_or("other");
        if filter.is_none() || filter == Some(bucket) {
            seen.insert(entry.name.clone());
            groups.get_mut(bucket).unwrap().push(item);
        }
    }
    if !unclassified.is_empty() {
        limitations.push(
            "Some Swift categories could not be established from the retained manglings. Unclassified observations remain inline regardless of the category filter.".to_string(),
        );
    }
    let mut total = 0usize;
    let mut categories = BTreeMap::new();
    for name in CATEGORIES {
        let items = groups.remove(name).unwrap_or_default();
        total += items.len();
        categories.insert(
            (*name).to_string(),
            obj(vec![("count", n(items.len() as u64)), ("items", Json::Arr(items))]),
        );
    }
    check_deadline()?;
    Ok(obj(vec![
        ("total", n(total as u64)),
        ("categories", Json::Obj(categories.into())),
        ("unclassified", Json::Arr(unclassified)),
        ("limitations", Json::Arr(limitations.iter().map(|text| s(text)).collect())),
    ]))
}

pub struct SwiftFacts {
    pub decls: Vec<Json>,
    pub relative_pointers: Vec<Json>,
    pub conformances: Vec<Json>,
    pub coverage: Vec<Json>,
}

pub fn decode_image(
    bytes: &[u8],
    image: &LoadedImage,
    path: &str,
    sha256: &str,
    max_records: usize,
    used: &mut usize,
) -> SwiftFacts {
    let mut decls = Vec::new();
    let mut relative_pointers = Vec::new();
    let mut conformances = Vec::new();
    let types = scan_nominals(
        bytes, image, path, sha256, "__swift5_types", "Swift type descriptor",
        max_records, used, &mut decls, &mut relative_pointers,
    );
    let extended = scan_nominals(
        bytes, image, path, sha256, "__swift5_types2", "Swift extended type descriptor",
        max_records, used, &mut decls, &mut relative_pointers,
    );
    let conformance = scan_conformances(
        bytes, image, path, sha256, max_records, used, &mut conformances, &mut relative_pointers,
    );
    let declarations = combine_scans(&types, &extended);
    let coverage_rows = vec![
        facet_coverage(
            "swift_declarations",
            &declarations,
            "image_has_no_swift_type_descriptor_section",
            "swift_nominal_descriptors_decoded",
            "one_or_more_swift_type_records_were_not_decoded",
        ),
        pointer_coverage(&relative_pointers, &[&types, &extended, &conformance]),
        facet_coverage(
            "swift_conformances",
            &conformance,
            "image_has_no_swift_conformance_section",
            "swift_conformances_decoded",
            "one_or_more_conformance_type_references_were_not_decoded",
        ),
        facet_coverage(
            "swift_type_extension",
            &extended,
            "image_has_no_extended_swift_type_section",
            "extended_swift_type_records_decoded",
            "one_or_more_extended_swift_type_records_were_not_decoded",
        ),
    ];
    SwiftFacts { decls, relative_pointers, conformances, coverage: coverage_rows }
}

struct Scan {
    present: bool,
    declared: u64,
    mapped: u64,
    examined: u64,
    decoded: u64,
    budget_short: bool,
    address_overflow: bool,
    oversize: bool,
    protocol_gap: bool,
    reference_gap: bool,
    witness_gap: bool,
    stride_remainder: bool,
    deadline_elapsed: bool,
}

fn scan_nominals(
    bytes: &[u8],
    image: &LoadedImage,
    path: &str,
    sha256: &str,
    section_name: &str,
    pointer_description: &str,
    max_records: usize,
    used: &mut usize,
    decls: &mut Vec<Json>,
    relative_pointers: &mut Vec<Json>,
) -> Scan {
    let Some(section) = image.section(section_name).cloned() else {
        return Scan::absent();
    };
    visit_records(image, bytes, &section, max_records, used, |field, rel, target| {
        if rel == 0 {
            return false;
        }
        let (status, reason) = pointer_decode(rel, target);
        relative_pointers.push(relative_pointer(
            image, path, sha256, field, rel, target, false, None, pointer_description, status, reason,
        ));
        let Some(target) = target else { return false };
        if let Some(decl) = nominal_decl(bytes, image, path, sha256, target, field, section_name) {
            let decoded = decode_status(&decl) == "decoded";
            decls.push(decl);
            return decoded;
        }
        false
    })
}

fn scan_conformances(
    bytes: &[u8],
    image: &LoadedImage,
    path: &str,
    sha256: &str,
    max_records: usize,
    used: &mut usize,
    conformances: &mut Vec<Json>,
    relative_pointers: &mut Vec<Json>,
) -> Scan {
    let Some(section) = image.section("__swift5_proto").cloned() else {
        return Scan::absent();
    };
    let mut protocol_gap = false;
    let mut reference_gap = false;
    let mut witness_gap = false;
    let mut scan = visit_records(image, bytes, &section, max_records, used, |field, rel, target| {
        if rel == 0 {
            return false;
        }
        let (status, reason) = pointer_decode(rel, target);
        relative_pointers.push(relative_pointer(
            image, path, sha256, field, rel, target, false, None, "Swift conformance descriptor", status, reason,
        ));
        let Some(target) = target else { return false };
        if let Some(built) = conformance_record(bytes, image, path, sha256, target, field) {
            protocol_gap |= !built.protocol_resolved;
            reference_gap |= !built.reference_decoded;
            witness_gap |= !built.witness_decoded;
            conformances.push(built.record);
            return built.protocol_resolved && built.reference_decoded && built.witness_decoded;
        }
        false
    });
    scan.reference_gap = reference_gap;
    scan.protocol_gap = protocol_gap;
    scan.witness_gap = witness_gap;
    scan
}

fn visit_records(
    image: &LoadedImage,
    bytes: &[u8],
    section: &SectionRef,
    max_records: usize,
    used: &mut usize,
    mut on_record: impl FnMut(u64, i32, Option<u64>) -> bool,
) -> Scan {
    let stride_remainder = section.size % RECORD_STRIDE != 0;
    let declared = section.size / RECORD_STRIDE;
    let mapped_bytes = contiguous_mapped_len(image, bytes.len(), section.addr, section.size);
    let mapped = mapped_bytes / RECORD_STRIDE;
    let room = max_records.saturating_sub(*used);
    let take = (mapped as usize).min(room);
    let mut examined = 0u64;
    let mut decoded = 0u64;
    let mut address_overflow = false;
    let mut deadline_elapsed = false;
    for index in 0..take {
        if check_deadline().is_err() {
            deadline_elapsed = true;
            break;
        }
        let Some(delta) = (index as u64).checked_mul(RECORD_STRIDE) else {
            address_overflow = true;
            break;
        };
        let Some(field) = section.addr.checked_add(delta) else {
            address_overflow = true;
            break;
        };
        *used += 1;
        examined += 1;
        let rel = image.read_i32(bytes, field).unwrap_or(0);
        let target = if rel == 0 { None } else { add_signed(field, rel) };
        if rel != 0 && target.is_none() {
            address_overflow = true;
        }
        if on_record(field, rel, target) {
            decoded += 1;
        }
        if check_deadline().is_err() {
            deadline_elapsed = true;
            break;
        }
    }
    Scan {
        present: true,
        declared,
        mapped,
        examined,
        decoded,
        budget_short: (mapped as usize) > take,
        address_overflow,
        oversize: declared > mapped,
        protocol_gap: false,
        reference_gap: false,
        witness_gap: false,
        stride_remainder,
        deadline_elapsed,
    }
}

fn contiguous_mapped_len(image: &LoadedImage, bytes_len: usize, start: u64, declared: u64) -> u64 {
    if declared == 0 || bytes_len == 0 {
        return 0;
    }
    let Some(base) = image.file_offset(start) else { return 0 };
    if base >= bytes_len as u64 {
        return 0;
    }
    let file_room = (bytes_len as u64) - base;
    let address_room = (u64::MAX - start).saturating_add(1);
    let limit = declared.min(file_room).min(address_room);
    let mut lo = 0u64;
    let mut hi = limit;
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        let Some(last) = start.checked_add(mid - 1) else {
            hi = mid - 1;
            continue;
        };
        let expected = match base.checked_add(mid - 1) {
            Some(value) => value,
            None => {
                hi = mid - 1;
                continue;
            }
        };
        if expected < bytes_len as u64 && image.file_offset(last) == Some(expected) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

impl Scan {
    fn absent() -> Self {
        Self {
            present: false,
            declared: 0,
            mapped: 0,
            examined: 0,
            decoded: 0,
            budget_short: false,
            address_overflow: false,
            oversize: false,
            protocol_gap: false,
            reference_gap: false,
            witness_gap: false,
            stride_remainder: false,
            deadline_elapsed: false,
        }
    }
}

fn combine_scans(first: &Scan, second: &Scan) -> Scan {
    Scan {
        present: first.present || second.present,
        declared: first.declared.saturating_add(second.declared),
        mapped: first.mapped.saturating_add(second.mapped),
        examined: first.examined.saturating_add(second.examined),
        decoded: first.decoded.saturating_add(second.decoded),
        budget_short: first.budget_short || second.budget_short,
        address_overflow: first.address_overflow || second.address_overflow,
        oversize: first.oversize || second.oversize,
        protocol_gap: first.protocol_gap || second.protocol_gap,
        reference_gap: first.reference_gap || second.reference_gap,
        witness_gap: first.witness_gap || second.witness_gap,
        stride_remainder: first.stride_remainder || second.stride_remainder,
        deadline_elapsed: first.deadline_elapsed || second.deadline_elapsed,
    }
}

fn facet_coverage(name: &str, scan: &Scan, absent: &str, decoded_reason: &str, partial_reason: &str) -> Json {
    let (status, reason) = if scan.deadline_elapsed {
        ("partial", "inspection_deadline_elapsed")
    } else if !scan.present || (scan.declared == 0 && scan.examined == 0 && !scan.stride_remainder) {
        ("unsupported", absent)
    } else if scan.budget_short || scan.address_overflow {
        ("partial", if scan.budget_short { "record_limit_reached" } else { "descriptor_address_overflowed" })
    } else if scan.oversize {
        ("partial", "declared_section_extends_past_mapped_bytes")
    } else if scan.decoded < scan.examined && scan.protocol_gap && scan.reference_gap {
        ("partial", "one_or_more_conformances_were_not_fully_decoded")
    } else if scan.decoded < scan.examined && scan.protocol_gap {
        ("partial", "one_or_more_protocol_identities_were_not_resolved")
    } else if scan.decoded < scan.examined && scan.witness_gap {
        ("partial", "one_or_more_witness_references_were_not_decoded")
    } else if scan.decoded < scan.examined {
        ("partial", partial_reason)
    } else if scan.stride_remainder {
        ("partial", "section_length_is_not_a_multiple_of_the_record_stride")
    } else {
        ("complete", decoded_reason)
    };
    coverage(name, status, reason, scan.examined, scan.decoded)
}

fn pointer_coverage(pointers: &[Json], scans: &[&Scan]) -> Json {
    let examined = pointers.len() as u64;
    let decoded = pointers.iter().filter(|row| decode_status(row) == "decoded").count() as u64;
    let malformed = scans.iter().any(|scan| scan.stride_remainder);
    let timed_out = scans.iter().any(|scan| scan.deadline_elapsed);
    let limited = scans.iter().any(|scan| scan.budget_short || scan.address_overflow || scan.oversize) || malformed;
    let (status, reason) = if timed_out {
        ("partial", "inspection_deadline_elapsed")
    } else if examined == 0 {
        ("unsupported", "no_swift_relative_pointers_were_decoded")
    } else if limited || decoded < examined {
        let reason = if scans.iter().any(|scan| scan.address_overflow) {
            "relative_pointer_address_overflowed"
        } else if decoded < examined {
            "one_or_more_relative_pointers_were_not_decoded"
        } else if scans.iter().any(|scan| scan.budget_short) {
            "record_limit_reached"
        } else if malformed {
            "section_length_is_not_a_multiple_of_the_record_stride"
        } else {
            "declared_section_extends_past_mapped_bytes"
        };
        ("partial", reason)
    } else {
        ("complete", "direct_relative_pointers_were_decoded_for_swift_type_records")
    };
    coverage("relative_pointers", status, reason, examined, decoded)
}

fn pointer_decode(rel: i32, target: Option<u64>) -> (&'static str, Option<&'static str>) {
    if rel != 0 && target.is_none() {
        ("partial", Some("relative_pointer_address_overflowed"))
    } else {
        ("decoded", None)
    }
}

fn nominal_decl(
    bytes: &[u8],
    image: &LoadedImage,
    path: &str,
    sha256: &str,
    target: u64,
    record: u64,
    section: &str,
) -> Option<Json> {
    let flags = image.read_u32(bytes, target)?;
    let kind = flags & 0x1f;
    let kind_name = match kind {
        16 => "class",
        17 => "struct",
        18 => "enum",
        _ => return None,
    };
    let name_field = target.checked_add(8)?;
    let name_rel = image.read_i32(bytes, name_field)?;
    if name_rel == 0 {
        return None;
    }
    let name_va = add_signed(name_field, name_rel)?;
    let name = image.cstr(bytes, name_va)?;
    let (qualified, module, anonymous, chain) = qualify(bytes, image, target);
    let access_field = target.checked_add(12)?;
    let access_rel = image.read_i32(bytes, access_field).unwrap_or(0);
    let accessor = if access_rel == 0 {
        None
    } else {
        add_signed(access_field, access_rel).map(|address| hex_addr(address))
    };
    let file_off = image.file_offset(target);
    let (chain_status, chain_reason) = chain_outcome(chain);
    Some(obj(vec![
        ("kind", s(kind_name)),
        ("name", s(&name)),
        ("qualified_name", if chain == ContextChain::Resolved { qualified.as_ref().map(|text| s(text)).unwrap_or(Json::Null) } else { Json::Null }),
        ("module", module.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        ("generic", Json::Bool(flags & 0x80 != 0)),
        ("anonymous_context", Json::Bool(anonymous)),
        ("accessor_address", accessor.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        ("location", location(Some(&hex_addr(target)), file_off)),
        ("decode", obj(vec![("status", s(chain_status)), ("reason", chain_reason)])),
        (
            "evidence",
            Json::Arr(vec![evidence(
                path,
                sha256,
                record,
                image.file_offset(record),
                &format!("Swift {kind_name} descriptor {name} recorded in {section}"),
            )]),
        ),
    ]))
}

struct BuiltConformance {
    record: Json,
    protocol_resolved: bool,
    reference_decoded: bool,
    witness_decoded: bool,
}

fn conformance_record(
    bytes: &[u8],
    image: &LoadedImage,
    path: &str,
    sha256: &str,
    target: u64,
    record: u64,
) -> Option<BuiltConformance> {
    let flags = image.read_u32(bytes, target.checked_add(12)?)?;
    let protocol_decode = resolve_pointer(image, bytes, target, PointerMode::Context);
    let (protocol, protocol_identity) = match protocol_decode {
        PointerDecode::ReservedBit => (None, protocol_unresolved("protocol_relative_pointer_reserved_bit_is_set")),
        PointerDecode::Ready(item) => {
            let identity = resolve_protocol_identity(bytes, image, Some(&item));
            (Some(item), identity)
        }
        _ => (None, resolve_protocol_identity(bytes, image, None)),
    };
    let type_field = target.checked_add(4)?;
    let type_pointer = match resolve_pointer(image, bytes, type_field, PointerMode::Indirectable) {
        PointerDecode::Ready(item) => Some(item),
        _ => None,
    };
    let witness = match target.checked_add(8) {
        Some(field) => resolve_witness(image, bytes, field),
        None => WitnessRef::Unreadable,
    };
    let type_reference = type_reference(bytes, image, flags, type_pointer.as_ref());
    let reference_decoded = decode_status(&type_reference) == "decoded";
    let witness_fault = match witness {
        WitnessRef::Reserved => Some("witness_table_kind_is_reserved"),
        WitnessRef::Unreadable => Some("witness_table_pointer_was_not_resolved"),
        _ => None,
    };
    let witness_decoded = witness_fault.is_none();
    let (witness_table, witness_kind, witness_accessor) = witness_json(&witness);
    let (record_status, record_reason) = if let Some(reason) = witness_fault {
        ("partial", s(reason))
    } else {
        match (reference_decoded, protocol_identity.resolved) {
            (true, true) => ("decoded", Json::Null),
            (false, false) => ("partial", s("conformance_type_reference_and_protocol_identity_were_not_resolved")),
            (false, true) => ("partial", s("conformance_type_reference_was_not_decoded")),
            (true, false) => ("partial", s(protocol_identity.reason)),
        }
    };
    let protocol_resolved = protocol_identity.resolved;
    Some(BuiltConformance {
        protocol_resolved,
        reference_decoded,
        witness_decoded,
        record: obj(vec![
        ("protocol_name", protocol_identity.name.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        ("protocol_module", protocol_identity.module.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        ("protocol_address", protocol.as_ref().map(|item| s(&hex_addr(item.address))).unwrap_or(Json::Null)),
        ("type_reference", type_reference),
        ("witness_table", witness_table),
        ("witness_kind", witness_kind),
        ("witness_accessor", witness_accessor),
        ("retroactive", Json::Bool(flags & (1 << 6) != 0)),
        ("synthesized_nonunique", Json::Bool(flags & (1 << 7) != 0)),
        ("conditional_requirements", n(((flags >> 8) & 0xff) as u64)),
        ("resilient_witnesses", Json::Bool(flags & (1 << 16) != 0)),
        ("generic_witness_table", Json::Bool(flags & (1 << 17) != 0)),
        ("conformance_of_protocol", Json::Bool(flags & (1 << 18) != 0)),
        ("global_actor_isolation", Json::Bool(flags & (1 << 19) != 0)),
        ("conditional_pack_descriptors", n(((flags >> 24) & 0xff) as u64)),
        ("location", location(Some(&hex_addr(target)), image.file_offset(target))),
        ("decode", obj(vec![("status", s(record_status)), ("reason", record_reason)])),
        (
            "evidence",
            Json::Arr(vec![evidence(
                path,
                sha256,
                record,
                image.file_offset(record),
                "Swift conformance descriptor",
            )]),
        ),
    ]),
    })
}

fn type_reference(bytes: &[u8], image: &LoadedImage, flags: u32, pointer: Option<&Resolved>) -> Json {
    let kind = match (flags >> 3) & 0x7 {
        0 => "direct_type_descriptor",
        1 => "indirect_type_descriptor",
        2 => "direct_objc_class_name",
        3 => "indirect_objc_class",
        _ => "unknown",
    };
    let Some(pointer) = pointer else {
        return obj(vec![
            ("kind", s(kind)),
            ("name", Json::Null),
            ("qualified_name", Json::Null),
            ("address", Json::Null),
            ("decode", obj(vec![("status", s("partial")), ("reason", s("type_reference_pointer_was_not_resolved"))])),
        ]);
    };
    if kind == "unknown" {
        return obj(vec![
            ("kind", s(kind)),
            ("name", Json::Null),
            ("qualified_name", Json::Null),
            ("address", s(&hex_addr(pointer.address))),
            ("decode", obj(vec![("status", s("partial")), ("reason", s("conformance_type_reference_kind_is_reserved"))])),
        ]);
    }
    let (address, name, qualified, chain) = match kind {
        "direct_type_descriptor" => match read_nominal(bytes, image, pointer.address) {
            NominalRead::Unreadable => {
                return type_reference_row(kind, None, None, Some(pointer.address), "partial", "type_reference_name_was_not_readable");
            }
            NominalRead::WrongKind => {
                return type_reference_row(kind, None, None, Some(pointer.address), "partial", "type_descriptor_kind_was_not_nominal");
            }
            NominalRead::Ready { name, qualified, chain } => (pointer.address, name, qualified, chain),
        },
        "indirect_type_descriptor" => match image.read_ptr(bytes, pointer.address) {
            Some(address) if address != 0 => match read_nominal(bytes, image, address) {
                NominalRead::Unreadable => {
                    return type_reference_row(kind, None, None, Some(address), "partial", "type_reference_name_was_not_readable");
                }
                NominalRead::WrongKind => {
                    return type_reference_row(kind, None, None, Some(address), "partial", "type_descriptor_kind_was_not_nominal");
                }
                NominalRead::Ready { name, qualified, chain } => (address, name, qualified, chain),
            },
            _ => {
                return type_reference_row(kind, None, None, Some(pointer.address), "partial", "indirect_type_descriptor_was_not_readable");
            }
        },
        "direct_objc_class_name" => {
            let name = image.cstr(bytes, pointer.address);
            (pointer.address, name, None, ContextChain::Resolved)
        }
        "indirect_objc_class" => match objc_class_name(bytes, image, pointer.address) {
            Some((address, name)) => (address, Some(name), None, ContextChain::Resolved),
            None => {
                return type_reference_row(kind, None, None, Some(pointer.address), "partial", "indirect_class_name_was_not_readable");
            }
        },
        _ => {
            return type_reference_row(kind, None, None, Some(pointer.address), "partial", "conformance_type_reference_kind_is_reserved");
        }
    };
    let (status, reason) = if chain == ContextChain::Resolved {
        if name.is_some() {
            ("decoded", Json::Null)
        } else {
            ("partial", s("type_reference_name_was_not_readable"))
        }
    } else {
        chain_outcome(chain)
    };
    obj(vec![
        ("kind", s(kind)),
        ("name", name.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        ("qualified_name", qualified.as_ref().map(|text| s(text)).unwrap_or(Json::Null)),
        ("address", s(&hex_addr(address))),
        ("decode", obj(vec![("status", s(status)), ("reason", reason)])),
    ])
}

fn objc_class_name(bytes: &[u8], image: &LoadedImage, variable: u64) -> Option<(u64, String)> {
    let class_ptr = image.read_ptr(bytes, variable)?;
    if class_ptr == 0 {
        return None;
    }
    let data = image.read_ptr(bytes, class_ptr.checked_add(32)?)?;
    let class_ro = data & !7;
    let name_ptr = image.read_ptr(bytes, class_ro.checked_add(24)?)?;
    let name = image.cstr(bytes, name_ptr)?;
    Some((class_ptr, name))
}

struct Resolved {
    address: u64,
    indirect: bool,
}

enum PointerMode {
    Indirectable,
    Context,
}

enum PointerDecode {
    Absent,
    Unreadable,
    Ready(Resolved),
    ReservedBit,
    Overflow,
}

enum WitnessRef {
    Absent,
    Table(u64),
    Accessor(u64),
    ConditionalAccessor(u64),
    Reserved,
    Unreadable,
}

fn resolve_pointer(image: &LoadedImage, bytes: &[u8], field: u64, mode: PointerMode) -> PointerDecode {
    let Some(raw) = image.read_i32(bytes, field) else {
        return PointerDecode::Unreadable;
    };
    if raw == 0 {
        return PointerDecode::Absent;
    }
    let (indirect, displacement) = match mode {
        PointerMode::Context if raw & 2 != 0 => return PointerDecode::ReservedBit,
        PointerMode::Context => ((raw & 1) != 0, raw & !1),
        PointerMode::Indirectable => {
            let indirect = (raw & 1) != 0;
            let displacement = if indirect { raw & !1 } else { raw };
            (indirect, displacement)
        }
    };
    let Some(address) = add_signed(field, displacement) else {
        return PointerDecode::Overflow;
    };
    if indirect {
        match image.read_ptr(bytes, address) {
            Some(address) if address != 0 => PointerDecode::Ready(Resolved { address, indirect: true }),
            Some(_) => PointerDecode::Absent,
            None => PointerDecode::Unreadable,
        }
    } else {
        PointerDecode::Ready(Resolved { address, indirect: false })
    }
}

fn resolve_witness(image: &LoadedImage, bytes: &[u8], field: u64) -> WitnessRef {
    let Some(raw) = image.read_i32(bytes, field) else {
        return WitnessRef::Unreadable;
    };
    if raw == 0 {
        return WitnessRef::Absent;
    }
    let kind = (raw as u32) & 3;
    if kind == 3 {
        return WitnessRef::Reserved;
    }
    let Some(address) = add_signed(field, raw & !3) else {
        return WitnessRef::Unreadable;
    };
    match kind {
        0 => WitnessRef::Table(address),
        1 => WitnessRef::Accessor(address),
        2 => WitnessRef::ConditionalAccessor(address),
        _ => WitnessRef::Reserved,
    }
}

fn witness_json(witness: &WitnessRef) -> (Json, Json, Json) {
    let (table, kind, accessor) = match witness {
        WitnessRef::Table(address) => (Some(hex_addr(*address)), Some("witness_table"), None),
        WitnessRef::Accessor(address) => (None, Some("accessor"), Some(hex_addr(*address))),
        WitnessRef::ConditionalAccessor(address) => (None, Some("conditional_accessor"), Some(hex_addr(*address))),
        WitnessRef::Reserved => (None, Some("reserved"), None),
        WitnessRef::Absent | WitnessRef::Unreadable => (None, None, None),
    };
    (
        table.as_deref().map(s).unwrap_or(Json::Null),
        kind.map(s).unwrap_or(Json::Null),
        accessor.as_deref().map(s).unwrap_or(Json::Null),
    )
}

fn context_identity(bytes: &[u8], image: &LoadedImage, start: u64) -> (Option<String>, Option<String>, Option<String>, ContextChain) {
    let name = context_name(bytes, image, start);
    let (qualified, module, _, chain) = qualify(bytes, image, start);
    let qualified = if chain == ContextChain::Resolved { qualified } else { None };
    (name, qualified, module, chain)
}

fn context_name(bytes: &[u8], image: &LoadedImage, start: u64) -> Option<String> {
    let name_field = start.checked_add(8)?;
    let rel = image.read_i32(bytes, name_field)?;
    if rel == 0 {
        return None;
    }
    image.cstr(bytes, add_signed(name_field, rel)?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextChain {
    Resolved,
    Cycled,
    DepthLimited,
    Broken,
    MangledContextUndecoded,
    ReservedKind,
    ReservedPointer,
    MissingModuleRoot,
}

fn chain_outcome(chain: ContextChain) -> (&'static str, Json) {
    match chain {
        ContextChain::Resolved => ("decoded", Json::Null),
        ContextChain::Cycled => ("partial", s("context_parent_chain_cycled")),
        ContextChain::DepthLimited => ("partial", s("context_parent_chain_exceeded_depth")),
        ContextChain::Broken => ("partial", s("context_parent_chain_was_not_resolved")),
        ContextChain::MangledContextUndecoded => ("partial", s("extension_context_was_not_decoded")),
        ContextChain::ReservedKind => ("partial", s("context_descriptor_kind_is_reserved")),
        ContextChain::ReservedPointer => ("partial", s("context_parent_pointer_reserved_bit_is_set")),
        ContextChain::MissingModuleRoot => ("partial", s("context_chain_has_no_module_root")),
    }
}

struct ProtocolResolution {
    name: Option<String>,
    module: Option<String>,
    resolved: bool,
    reason: &'static str,
}

fn resolve_protocol_identity(bytes: &[u8], image: &LoadedImage, resolved: Option<&Resolved>) -> ProtocolResolution {
    let Some(resolved) = resolved else {
        return protocol_unresolved("protocol_identity_was_not_resolved");
    };
    let Some(flags) = image.read_u32(bytes, resolved.address) else {
        return protocol_unresolved("protocol_identity_was_not_resolved");
    };
    if flags & 0x1f != CONTEXT_KIND_PROTOCOL {
        return protocol_unresolved("protocol_descriptor_kind_was_not_protocol");
    }
    let (name, _qualified, module, chain) = context_identity(bytes, image, resolved.address);
    if chain == ContextChain::Resolved && name.is_some() {
        return ProtocolResolution { name, module, resolved: true, reason: "protocol_identity_was_not_resolved" };
    }
    let reason = match chain {
        ContextChain::Resolved => "protocol_identity_was_not_resolved",
        ContextChain::Cycled => "context_parent_chain_cycled",
        ContextChain::DepthLimited => "context_parent_chain_exceeded_depth",
        ContextChain::Broken => "context_parent_chain_was_not_resolved",
        ContextChain::MangledContextUndecoded => "extension_context_was_not_decoded",
        ContextChain::ReservedKind => "context_descriptor_kind_is_reserved",
        ContextChain::ReservedPointer => "context_parent_pointer_reserved_bit_is_set",
        ContextChain::MissingModuleRoot => "context_chain_has_no_module_root",
    };
    ProtocolResolution { name, module, resolved: false, reason }
}

fn protocol_unresolved(reason: &'static str) -> ProtocolResolution {
    ProtocolResolution { name: None, module: None, resolved: false, reason }
}

enum NominalRead {
    Unreadable,
    WrongKind,
    Ready { name: Option<String>, qualified: Option<String>, chain: ContextChain },
}

fn read_nominal(bytes: &[u8], image: &LoadedImage, address: u64) -> NominalRead {
    let Some(flags) = image.read_u32(bytes, address) else {
        return NominalRead::Unreadable;
    };
    if !is_nominal_kind(flags & 0x1f) {
        return NominalRead::WrongKind;
    }
    let (name, qualified, _, chain) = context_identity(bytes, image, address);
    NominalRead::Ready { name, qualified, chain }
}

fn is_nominal_kind(kind: u32) -> bool {
    matches!(kind, CONTEXT_KIND_CLASS | CONTEXT_KIND_STRUCT | CONTEXT_KIND_ENUM)
}

fn is_type_context_kind(kind: u32) -> bool {
    (CONTEXT_KIND_CLASS..=CONTEXT_KIND_TYPE_LAST).contains(&kind)
}

fn type_reference_row(kind: &str, name: Option<&str>, qualified: Option<&str>, address: Option<u64>, status: &str, reason: &str) -> Json {
    obj(vec![
        ("kind", s(kind)),
        ("name", name.map(s).unwrap_or(Json::Null)),
        ("qualified_name", qualified.map(s).unwrap_or(Json::Null)),
        ("address", address.map(|value| s(&hex_addr(value))).unwrap_or(Json::Null)),
        ("decode", obj(vec![("status", s(status)), ("reason", s(reason))])),
    ])
}

fn qualify(bytes: &[u8], image: &LoadedImage, start: u64) -> (Option<String>, Option<String>, bool, ContextChain) {
    let mut names = Vec::new();
    let mut module = None;
    let mut mangled_module = None;
    let mut anonymous = false;
    let mut chain = ContextChain::Resolved;
    let mut seen = BTreeSet::new();
    let mut cursor = Some(start);
    for _ in 0..CONTEXT_WALK_LIMIT {
        if check_deadline().is_err() {
            chain = ContextChain::Broken;
            break;
        }
        let Some(current) = cursor.take() else { break };
        if !seen.insert(current) {
            chain = ContextChain::Cycled;
            break;
        }
        let Some(flags) = image.read_u32(bytes, current) else {
            chain = ContextChain::Broken;
            break;
        };
        let kind = flags & 0x1f;
        let Some(parent_field) = current.checked_add(4) else {
            chain = ContextChain::Broken;
            break;
        };
        let Some(name_field) = current.checked_add(8) else {
            chain = ContextChain::Broken;
            break;
        };
        let parent_decode = match resolve_pointer(image, bytes, parent_field, PointerMode::Context) {
            PointerDecode::Unreadable => {
                chain = ContextChain::Broken;
                break;
            }
            other => other,
        };
        let name = match image.read_i32(bytes, name_field) {
            None => {
                chain = ContextChain::Broken;
                break;
            }
            Some(0) => None,
            Some(rel) => match add_signed(name_field, rel) {
                Some(address) => image.cstr(bytes, address),
                None => {
                    chain = ContextChain::Broken;
                    break;
                }
            },
        };
        if !adopt_context(kind, name, &mut names, &mut module, &mut mangled_module, &mut anonymous, &mut chain) {
            break;
        }
        match parent_decode {
            PointerDecode::Absent => cursor = None,
            PointerDecode::ReservedBit => {
                chain = ContextChain::ReservedPointer;
                break;
            }
            PointerDecode::Unreadable | PointerDecode::Overflow => {
                chain = ContextChain::Broken;
                break;
            }
            PointerDecode::Ready(resolved) => {
                if image.file_offset(resolved.address).is_some() {
                    cursor = Some(resolved.address);
                } else {
                    chain = ContextChain::Broken;
                    break;
                }
            }
        }
    }
    if chain == ContextChain::Resolved && cursor.is_some() {
        chain = ContextChain::DepthLimited;
    }
    if chain == ContextChain::Resolved && module.is_none() {
        chain = ContextChain::MissingModuleRoot;
    }
    if module.is_none() {
        module = mangled_module;
    }
    names.reverse();
    let qualified = if chain != ContextChain::Resolved || names.is_empty() { None } else { Some(names.join(".")) };
    (qualified, module, anonymous, chain)
}

fn adopt_context(
    kind: u32,
    name: Option<String>,
    names: &mut Vec<String>,
    module: &mut Option<String>,
    mangled_module: &mut Option<String>,
    anonymous: &mut bool,
    chain: &mut ContextChain,
) -> bool {
    if kind == CONTEXT_KIND_MODULE {
        return match name {
            Some(name) if !name.is_empty() => {
                if module.is_none() {
                    *module = Some(name);
                }
                true
            }
            _ => {
                *chain = ContextChain::MissingModuleRoot;
                false
            }
        };
    }
    if kind == CONTEXT_KIND_ANONYMOUS {
        *anonymous = true;
        return true;
    }
    if kind == CONTEXT_KIND_EXTENSION || kind == CONTEXT_KIND_OPAQUE {
        match name.as_deref().and_then(extended_nominal_path) {
            Some((mod_name, type_names)) => {
                if mangled_module.is_none() {
                    *mangled_module = Some(mod_name);
                }
                for type_name in type_names.into_iter().rev() {
                    names.push(type_name);
                }
                true
            }
            None => {
                *chain = ContextChain::MangledContextUndecoded;
                false
            }
        }
    } else if is_type_context_kind(kind) || kind == CONTEXT_KIND_PROTOCOL {
        match name {
            Some(name) => {
                names.push(name);
                true
            }
            None => {
                *chain = ContextChain::Broken;
                false
            }
        }
    } else {
        *chain = ContextChain::ReservedKind;
        false
    }
}

struct NominalPath {
    module: String,
    types: Vec<String>,
}

struct MangleCursor<'a> {
    text: &'a str,
    bytes: &'a [u8],
    offset: usize,
    words: Vec<String>,
}

fn extended_nominal_path(mangled: &str) -> Option<(String, Vec<String>)> {
    let mut cursor = MangleCursor::from_prefix(mangled)?;
    let path = cursor.parse_nominal_path()?;
    cursor.parse_type_postfixes(0)?;
    if cursor.offset != cursor.bytes.len() {
        return None;
    }
    Some((path.module, path.types))
}

fn nominal_prefix(mangled: &str) -> Option<usize> {
    let bytes = mangled.as_bytes();
    if bytes.starts_with(b"_$s") || bytes.starts_with(b"_$S") {
        Some(3)
    } else if bytes.starts_with(b"$s") || bytes.starts_with(b"$S") {
        Some(2)
    } else {
        None
    }
}

impl<'a> MangleCursor<'a> {
    fn from_prefix(mangled: &'a str) -> Option<Self> {
        let offset = nominal_prefix(mangled)?;
        Some(Self { text: mangled, bytes: mangled.as_bytes(), offset, words: Vec::new() })
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.offset += 1;
            true
        } else {
            false
        }
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.bytes.get(self.offset..).is_some_and(|tail| tail.starts_with(prefix.as_bytes()))
    }

    fn parse_nominal_path(&mut self) -> Option<NominalPath> {
        let module = self.parse_module()?;
        let mut types = Vec::new();
        loop {
            if types.len() >= CONTEXT_WALK_LIMIT {
                return None;
            }
            let checkpoint = self.offset;
            let word_count = self.words.len();
            match self.try_decl_and_kind() {
                Some(name) => types.push(name),
                None => {
                    self.offset = checkpoint;
                    self.words.truncate(word_count);
                    break;
                }
            }
        }
        if types.is_empty() {
            None
        } else {
            Some(NominalPath { module, types })
        }
    }

    fn parse_module(&mut self) -> Option<String> {
        if self.starts_with("So") {
            self.offset = self.offset.checked_add(2)?;
            return Some("ObjC".to_string());
        }
        if self.starts_with("SC") {
            self.offset = self.offset.checked_add(2)?;
            return Some("C".to_string());
        }
        if self.eat(b's') {
            return Some("Swift".to_string());
        }
        self.take_identifier()
    }

    fn take_identifier(&mut self) -> Option<String> {
        let (name, next) = decode_identifier(self.text, self.offset, &mut self.words)?;
        self.offset = next;
        Some(name)
    }

    fn try_decl_and_kind(&mut self) -> Option<String> {
        let saved_offset = self.offset;
        let saved_words = self.words.len();
        let Some(name) = self.take_identifier() else { return None };
        let kind_at = match self.decl_kind_index(self.offset) {
            Some(kind_at) => kind_at,
            None => {
                self.offset = saved_offset;
                self.words.truncate(saved_words);
                return None;
            }
        };
        let kind = match self.bytes.get(kind_at).copied() {
            Some(kind) => kind,
            None => {
                self.offset = saved_offset;
                self.words.truncate(saved_words);
                return None;
            }
        };
        if !matches!(kind, b'C' | b'V' | b'O' | b'P') {
            self.offset = saved_offset;
            self.words.truncate(saved_words);
            return None;
        }
        match kind_at.checked_add(1) {
            Some(next) => {
                self.offset = next;
                Some(name)
            }
            None => {
                self.offset = saved_offset;
                self.words.truncate(saved_words);
                None
            }
        }
    }

    fn decl_kind_index(&mut self, after_ident: usize) -> Option<usize> {
        let saved_words = self.words.len();
        if let Some(end) = file_private_end(self.text, after_ident, &mut self.words) {
            return Some(end);
        }
        self.words.truncate(saved_words);
        if self.bytes.get(after_ident) == Some(&b'L') {
            if let Some(after_index) = self.index_end(after_ident.checked_add(1)?) {
                if matches!(self.bytes.get(after_index), Some(b'C' | b'V' | b'O' | b'P')) {
                    return Some(after_index);
                }
            }
        }
        Some(after_ident)
    }

    fn index_end(&self, at: usize) -> Option<usize> {
        if self.bytes.get(at) == Some(&b'_') {
            return at.checked_add(1);
        }
        let end = self.natural_end(at)?;
        if self.bytes.get(end) != Some(&b'_') {
            return None;
        }
        end.checked_add(1)
    }

    fn natural_end(&self, at: usize) -> Option<usize> {
        let bytes = self.bytes;
        if at >= bytes.len() || !bytes[at].is_ascii_digit() || bytes[at] == b'0' {
            return None;
        }
        let mut index = at;
        let mut digits = 0usize;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            digits += 1;
            if digits > 9 {
                return None;
            }
            index += 1;
        }
        Some(index)
    }

    fn parse_type_postfixes(&mut self, depth: usize) -> Option<()> {
        let limit = self.bytes.len().saturating_add(1);
        for _ in 0..limit {
            if check_deadline().is_err() {
                return None;
            }
            if self.starts_with("Sg") {
                self.offset = self.offset.checked_add(2)?;
                continue;
            }
            if self.peek() == Some(b'y') {
                self.parse_bound_generic_args(depth)?;
                continue;
            }
            return Some(());
        }
        None
    }

    fn parse_bound_generic_args(&mut self, depth: usize) -> Option<()> {
        if depth >= CONTEXT_WALK_LIMIT {
            return None;
        }
        if !self.eat(b'y') {
            return None;
        }
        let next_depth = depth.checked_add(1)?;
        let limit = self.bytes.len().saturating_add(1);
        for _ in 0..limit {
            if check_deadline().is_err() {
                return None;
            }
            if self.eat(b'G') {
                return Some(());
            }
            if self.offset >= self.bytes.len() {
                return None;
            }
            if self.eat(b'_') {
                continue;
            }
            self.parse_type(next_depth)?;
        }
        None
    }

    fn parse_type(&mut self, depth: usize) -> Option<()> {
        if depth >= CONTEXT_WALK_LIMIT {
            return None;
        }
        let before = self.offset;
        self.parse_type_atom()?;
        self.parse_type_postfixes(depth)?;
        if self.offset <= before {
            None
        } else {
            Some(())
        }
    }

    fn parse_type_atom(&mut self) -> Option<()> {
        if self.starts_with("So") || self.starts_with("SC") || self.peek() == Some(b's') || self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            let saved = self.offset;
            if self.parse_nominal_path().is_some() {
                return Some(());
            }
            self.offset = saved;
        }
        match self.peek()? {
            b'S' => self.parse_standard_substitution().map(|_| ()),
            b'A' => self.parse_substitution(),
            b'x' => {
                self.offset += 1;
                Some(())
            }
            b'q' => {
                self.offset += 1;
                self.parse_generic_param_index()
            }
            b'B' => self.parse_builtin(),
            b'y' if self.starts_with("yt") => {
                self.offset = self.offset.checked_add(2)?;
                Some(())
            }
            _ => None,
        }
    }

    fn parse_standard_substitution(&mut self) -> Option<&'static str> {
        if !self.eat(b'S') {
            return None;
        }
        if self.peek().is_some_and(|byte| byte.is_ascii_digit() && byte != b'0') {
            self.parse_natural()?;
        }
        if self.eat(b'c') {
            return known_type_kind_2(self.bytes.get(self.offset).copied()?).map(|name| {
                self.offset += 1;
                name
            });
        }
        let kind = self.bytes.get(self.offset).copied()?;
        let name = known_type_kind(kind)?;
        self.offset += 1;
        Some(name)
    }

    fn parse_natural(&mut self) -> Option<u32> {
        let start = self.offset;
        let mut value: u32 = 0;
        let mut digits = 0u32;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            let byte = self.peek()?;
            if digits == 0 && byte == b'0' {
                break;
            }
            if digits >= 9 {
                self.offset = start;
                return None;
            }
            let Some(next) = value.checked_mul(10).and_then(|item| item.checked_add(u32::from(byte - b'0'))) else {
                self.offset = start;
                return None;
            };
            value = next;
            self.offset += 1;
            digits += 1;
        }
        if digits == 0 {
            self.offset = start;
            None
        } else {
            Some(value)
        }
    }

    fn parse_generic_param_index(&mut self) -> Option<()> {
        if self.eat(b'z') || self.eat(b's') {
            return Some(());
        }
        if self.eat(b'd') {
            self.consume_index()?;
            return self.consume_index();
        }
        self.consume_index()
    }

    fn consume_index(&mut self) -> Option<()> {
        let end = self.index_end(self.offset)?;
        self.offset = end;
        Some(())
    }

    fn parse_substitution(&mut self) -> Option<()> {
        if !self.eat(b'A') {
            return None;
        }
        if self.eat(b'_') {
            return Some(());
        }
        if self.peek().is_some_and(|byte| byte.is_ascii_digit() && byte != b'0') {
            let checkpoint = self.offset;
            if self.parse_natural().is_some() && self.eat(b'_') {
                return Some(());
            }
            self.offset = checkpoint;
        }
        let limit = self.bytes.len().saturating_add(1);
        for _ in 0..limit {
            if self.peek().is_some_and(|byte| byte.is_ascii_digit() && byte != b'0') {
                self.parse_natural()?;
            }
            match self.peek() {
                Some(byte) if byte.is_ascii_lowercase() => self.offset += 1,
                Some(byte) if byte.is_ascii_uppercase() => {
                    self.offset += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
        None
    }

    fn parse_builtin(&mut self) -> Option<()> {
        if !self.eat(b'B') {
            return None;
        }
        match self.bytes.get(self.offset).copied()? {
            b'b' | b'B' | b'c' | b'D' | b'e' | b'd' | b'I' | b'j' | b'P' | b'O' | b'o' | b'p' | b't' | b'w' | b'A' => {
                self.offset += 1;
                Some(())
            }
            b'f' | b'i' => {
                self.offset += 1;
                self.parse_natural()?;
                if self.eat(b'_') { Some(()) } else { None }
            }
            _ => None,
        }
    }
}

fn known_type_kind(kind: u8) -> Option<&'static str> {
    Some(match kind {
        b'A' => "AutoreleasingUnsafeMutablePointer",
        b'a' => "Array",
        b'B' => "BinaryFloatingPoint",
        b'b' => "Bool",
        b'D' => "Dictionary",
        b'd' => "Float64",
        b'E' => "Encodable",
        b'e' => "Decodable",
        b'F' => "FloatingPoint",
        b'f' => "Float32",
        b'G' => "RandomNumberGenerator",
        b'H' => "Hashable",
        b'h' => "Set",
        b'I' => "DefaultIndices",
        b'i' => "Int",
        b'J' => "Character",
        b'j' => "Numeric",
        b'K' => "BidirectionalCollection",
        b'k' => "RandomAccessCollection",
        b'L' => "Comparable",
        b'l' => "Collection",
        b'M' => "MutableCollection",
        b'm' => "RangeReplaceableCollection",
        b'N' => "ClosedRange",
        b'n' => "Range",
        b'O' => "ObjectIdentifier",
        b'P' => "UnsafePointer",
        b'p' => "UnsafeMutablePointer",
        b'Q' => "Equatable",
        b'q' => "Optional",
        b'R' => "UnsafeBufferPointer",
        b'r' => "UnsafeMutableBufferPointer",
        b'S' => "String",
        b's' => "Substring",
        b'T' => "Sequence",
        b't' => "IteratorProtocol",
        b'U' => "UnsignedInteger",
        b'u' => "UInt",
        b'V' => "UnsafeRawPointer",
        b'v' => "UnsafeMutableRawPointer",
        b'W' => "UnsafeRawBufferPointer",
        b'w' => "UnsafeMutableRawBufferPointer",
        b'X' => "RangeExpression",
        b'x' => "Strideable",
        b'Y' => "RawRepresentable",
        b'y' => "StringProtocol",
        b'Z' => "SignedInteger",
        b'z' => "BinaryInteger",
        _ => return None,
    })
}

fn known_type_kind_2(kind: u8) -> Option<&'static str> {
    Some(match kind {
        b'A' => "Actor",
        b'C' => "CheckedContinuation",
        b'c' => "UnsafeContinuation",
        b'E' => "CancellationError",
        b'e' => "UnownedSerialExecutor",
        b'F' => "Executor",
        b'f' => "SerialExecutor",
        b'G' => "TaskGroup",
        b'g' => "ThrowingTaskGroup",
        b'I' => "AsyncIteratorProtocol",
        b'i' => "AsyncSequence",
        b'J' => "UnownedJob",
        b'M' => "MainActor",
        b'P' => "TaskPriority",
        b'S' => "AsyncStream",
        b's' => "AsyncThrowingStream",
        b'T' => "Task",
        b't' => "UnsafeCurrentTask",
        _ => return None,
    })
}

fn add_signed(base: u64, delta: i32) -> Option<u64> {
    if delta < 0 {
        base.checked_sub(u64::from(delta.unsigned_abs()))
    } else {
        base.checked_add(u64::from(delta as u32))
    }
}

fn nested_status<'a>(value: &'a Json, object_key: &str) -> &'a str {
    let Json::Obj(map) = value else { return "" };
    match map.get(object_key) {
        Some(Json::Obj(inner)) => decode_status_map(inner),
        _ => "",
    }
}

fn decode_status(value: &Json) -> &str {
    let Json::Obj(map) = value else { return "" };
    decode_status_map(map)
}

fn decode_status_map(map: &BTreeMap<String, Json>) -> &str {
    match map.get("decode") {
        Some(Json::Obj(decode)) => json_str(decode.get("status")),
        _ => "",
    }
}

fn json_text<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    let Json::Obj(map) = value else { return None };
    match map.get(key) {
        Some(Json::Str(text)) if !text.is_empty() => Some(text.as_str()),
        _ => None,
    }
}

fn relative_pointer(
    image: &LoadedImage,
    path: &str,
    sha256: &str,
    field: u64,
    displacement: i32,
    target: Option<u64>,
    indirectable: bool,
    indirect: Option<bool>,
    description: &str,
    status: &str,
    reason: Option<&str>,
) -> Json {
    obj(vec![
        ("field", location(Some(&hex_addr(field)), image.file_offset(field))),
        (
            "target",
            match target {
                Some(target) => location(Some(&hex_addr(target)), image.file_offset(target)),
                None => location(None, None),
            },
        ),
        ("displacement", Json::Num(displacement.to_string())),
        ("indirectable", Json::Bool(indirectable)),
        ("indirect", match indirect {
            Some(value) => Json::Bool(value),
            None => Json::Null,
        }),
        ("decode", obj(vec![("status", s(status)), ("reason", reason.map(s).unwrap_or(Json::Null))])),
        (
            "evidence",
            Json::Arr(vec![evidence(path, sha256, field, image.file_offset(field), description)]),
        ),
    ])
}

fn location(address: Option<&str>, file_offset: Option<u64>) -> Json {
    obj(vec![
        ("address", address.map(s).unwrap_or(Json::Null)),
        ("file_offset", file_offset.map(n).unwrap_or(Json::Null)),
    ])
}

fn evidence(path: &str, sha256: &str, va: u64, file_offset: Option<u64>, description: &str) -> Json {
    obj(vec![
        ("kind", s("binary_metadata")),
        ("description", s(description)),
        ("location", location(Some(&hex_addr(va)), file_offset)),
        ("artifact_path", s(path)),
        ("artifact_sha256", s(sha256)),
    ])
}

fn coverage(facet: &str, status: &str, reason: &str, examined: u64, decoded: u64) -> Json {
    obj(vec![
        ("facet", s(facet)),
        ("status", s(status)),
        ("reason", s(reason)),
        ("examined", n(examined)),
        ("decoded", n(decoded)),
    ])
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}
fn s(value: &str) -> Json { Json::Str(value.to_string()) }
fn n(value: u64) -> Json { Json::Num(value.to_string()) }
