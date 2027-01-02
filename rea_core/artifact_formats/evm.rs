use super::*;
use crate::Json::{Arr, Bool, Null};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
const MAX_RETAINED_RECORD: usize = 16 * 1024 * 1024;

struct RetainedEvidence {
    records: BTreeMap<String, crate::Json>,
    order: Vec<String>,
    bytes: usize,
}

fn retained_evidence() -> &'static Mutex<RetainedEvidence> {
    static STORE: OnceLock<Mutex<RetainedEvidence>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(RetainedEvidence { records: BTreeMap::new(), order: Vec::new(), bytes: 0 }))
}

fn retain(id: &str, value: &crate::Json, bytes: usize) -> bool {
    if bytes > MAX_RETAINED_RECORD { return false; }
    let mut store = retained_evidence().lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(previous) = store.records.remove(id) {
        store.bytes = store.bytes.saturating_sub(previous.string().len());
        store.order.retain(|value| value != id);
    }
    while store.bytes.saturating_add(bytes) > MAX_RETAINED_BYTES {
        if store.order.is_empty() { break; }
        let oldest = store.order.remove(0);
        if let Some(previous) = store.records.remove(&oldest) {
            store.bytes = store.bytes.saturating_sub(previous.string().len());
        }
    }
    if store.bytes.saturating_add(bytes) > MAX_RETAINED_BYTES { return false; }
    store.records.insert(id.to_string(), value.clone());
    store.order.push(id.to_string());
    store.bytes = store.bytes.saturating_add(bytes);
    true
}

pub fn retained_evidence_by_id(id: &str) -> Result<crate::Json, String> {
    retained_evidence().lock().unwrap_or_else(|poison| poison.into_inner())
        .records.get(id).cloned().ok_or_else(|| format!("retained EVM Evidence {id} is not present in this process"))
}

#[derive(Clone, Copy)]
struct Instruction {
    offset: usize,
    opcode: u8,
    push: Option<(usize, usize)>,
}

fn limit(args: &Json, name: &str, default: usize) -> Result<usize, String> {
    let limits = match args.get("producer_limits") { Ok(value) => value, Err(_) => return Ok(default) };
    match limits.get(name) {
        Ok(crate::Json::Num(value)) => value.parse::<usize>().map_err(|_| format!("producer_limits.{name} must be a positive integer")),
        Ok(crate::Json::Str(value)) => value.parse::<usize>().map_err(|_| format!("producer_limits.{name} must be a positive integer")),
        Err(_) => Ok(default),
        _ => Err(format!("producer_limits.{name} must be a positive integer")),
    }
}

#[derive(Clone)]
enum CborValue {
    Integer(String),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
}

struct CborReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> CborReader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self.offset.checked_add(length).ok_or("CBOR length overflow")?;
        let value = self.bytes.get(self.offset..end).ok_or("Truncated CBOR metadata")?;
        self.offset = end;
        Ok(value)
    }

    fn argument(&mut self, additional: u8) -> Result<Option<u64>, String> {
        let value = match additional {
            0..=23 => Some(u64::from(additional)),
            24 => Some(u64::from(*self.take(1)?.first().unwrap())),
            25 => Some(u64::from(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))),
            26 => Some(u64::from(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))),
            27 => Some(u64::from_be_bytes(self.take(8)?.try_into().unwrap())),
            31 => return Err("indefinite_length".into()),
            _ => return Err("Reserved CBOR additional information".into()),
        };
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<Option<CborValue>, String> {
        if depth > 64 { return Err("nesting_exceeds_profile".into()); }
        let initial = *self.take(1)?.first().unwrap();
        let major = initial >> 5;
        let additional = initial & 31;
        if major == 7 {
            return match additional {
                20 => Ok(Some(CborValue::Bool(false))),
                21 => Ok(Some(CborValue::Bool(true))),
                22 => Ok(Some(CborValue::Null)),
                23 => Err("undefined_outside_profile".into()),
                24..=27 => Err("tag_or_float".into()),
                31 => Err("indefinite_length".into()),
                _ => Err("simple_value_outside_profile".into()),
            };
        }
        let count = self.argument(additional)?;
        let length = count.and_then(|value| usize::try_from(value).ok());
        if count.is_some() && length.is_none() { return Err("CBOR length is not representable".into()); }
        match major {
            0 => Ok(Some(CborValue::Integer(count.unwrap().to_string()))),
            1 => {
                let value = count.unwrap();
                let negative = i128::from(value).saturating_add(1).saturating_neg();
                Ok(Some(CborValue::Integer(negative.to_string())))
            }
            2 | 3 => {
                let mut collected = Vec::new();
                if let Some(length) = length {
                    collected.extend_from_slice(self.take(length)?);
                } else {
                    loop {
                        if self.bytes.get(self.offset) == Some(&0xff) { self.offset += 1; break; }
                        let value = self.value(depth + 1)?.ok_or("Unexpected CBOR break")?;
                        match (major, value) {
                            (2, CborValue::Bytes(part)) => collected.extend(part),
                            (3, CborValue::Text(part)) => collected.extend_from_slice(part.as_bytes()),
                            _ => return Err("indefinite_length".into()),
                        }
                    }
                }
                if major == 2 { Ok(Some(CborValue::Bytes(collected))) }
                else { Ok(Some(CborValue::Text(String::from_utf8(collected).map_err(|_| "CBOR metadata text is not UTF-8")?))) }
            }
            4 => {
                let mut values = Vec::new();
                if let Some(length) = length {
                    if length > self.bytes.len().saturating_sub(self.offset) { return Err("CBOR array exceeds metadata extent".into()); }
                    for _ in 0..length { values.push(self.value(depth + 1)?.ok_or("Unexpected CBOR break")?); }
                } else {
                    loop {
                        if self.bytes.get(self.offset) == Some(&0xff) { self.offset += 1; break; }
                        values.push(self.value(depth + 1)?.ok_or("Unexpected CBOR break")?);
                    }
                }
                Ok(Some(CborValue::Array(values)))
            }
            5 => {
                let mut values = Vec::new();
                if let Some(length) = length {
                    if length > self.bytes.len().saturating_sub(self.offset) / 2 { return Err("CBOR map exceeds metadata extent".into()); }
                    for _ in 0..length {
                        let key = self.value(depth + 1)?.ok_or("Unexpected CBOR break")?;
                        let value = self.value(depth + 1)?.ok_or("Unexpected CBOR break")?;
                        values.push((key, value));
                    }
                } else {
                    loop {
                        if self.bytes.get(self.offset) == Some(&0xff) { self.offset += 1; break; }
                        let key = self.value(depth + 1)?.ok_or("Unexpected CBOR break")?;
                        let value = self.value(depth + 1)?.ok_or("Unexpected CBOR break")?;
                        values.push((key, value));
                    }
                }
                Ok(Some(CborValue::Map(values)))
            }
            6 => Err("tag_or_float".into()),
            _ => Err("Unsupported CBOR metadata value".into()),
        }
    }
}

fn cbor_key_identity(value: &CborValue) -> String {
    match value {
        CborValue::Integer(value) => format!("i:{value}"),
        CborValue::Bytes(value) => format!("b:{}", super::hex(value)),
        CborValue::Text(value) => format!("t:{value}"),
        CborValue::Array(values) => format!("a:[{}]", values.iter().map(cbor_key_identity).collect::<Vec<_>>().join(",")),
        CborValue::Map(values) => {
            let mut entries: Vec<String> = values.iter().map(|(key, value)| format!("{}:{}", cbor_key_identity(key), cbor_key_identity(value))).collect();
            entries.sort();
            format!("m:{{{}}}", entries.join(","))
        }
        CborValue::Bool(value) => format!("bool:{value}"),
        CborValue::Null => "null".into(),
    }
}

fn validate_cbor_maps(value: &CborValue) -> Result<(), String> {
    match value {
        CborValue::Array(values) => {
            for value in values { validate_cbor_maps(value)?; }
        }
        CborValue::Map(values) => {
            let mut keys = HashSet::new();
            for (key, value) in values {
                let identity = cbor_key_identity(key);
                if !keys.insert(identity) { return Err("repeated_map_key".into()); }
                validate_cbor_maps(key)?;
                validate_cbor_maps(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn solidity_scalar(value: &CborValue) -> Json {
    match value {
        CborValue::Integer(value) => super::object(vec![("kind", super::text("integer")), ("value", super::text(value))]),
        CborValue::Bytes(value) => super::object(vec![("kind", super::text("bytes")), ("value", super::text(&super::hex(value)))]),
        CborValue::Text(value) => super::object(vec![("kind", super::text("text")), ("value", super::text(value))]),
        CborValue::Array(_) => super::object(vec![("kind", super::text("uninterpreted")), ("container", super::text("array"))]),
        CborValue::Map(_) => super::object(vec![("kind", super::text("uninterpreted")), ("container", super::text("map"))]),
        CborValue::Bool(value) => super::object(vec![("kind", super::text("boolean")), ("value", Bool(*value))]),
        CborValue::Null => super::object(vec![("kind", super::text("null"))]),
    }
}

fn unavailable_metadata() -> Json {
    super::object(vec![
        ("profile", super::text("terminal-cbor-scalars-v1")),
        ("status", super::text("unavailable")),
        ("bytecode_offset", Null),
        ("cbor_bytes", Null),
        ("entries", Arr(Vec::new())),
        ("compiler_version", Null),
        ("diagnostic", super::text("No plausible terminal CBOR map was identified; Solidity origin and metadata absence remain unknown.")),
    ])
}

fn metadata_trailer(bytes: &[u8]) -> Option<(usize, Json)> {
    if bytes.len() < 3 { return Some((bytes.len(), unavailable_metadata())); }
    let suffix = bytes.len() - 2;
    let length = usize::from(u16::from_be_bytes(bytes.get(suffix..)?.try_into().ok()?));
    let Some(offset) = suffix.checked_sub(length) else { return Some((bytes.len(), unavailable_metadata())); };
    if length == 0 || bytes.get(offset).map(|value| value >> 5) != Some(5) {
        return Some((bytes.len(), unavailable_metadata()));
    }
    let mut result = super::object(vec![
        ("profile", super::text("terminal-cbor-scalars-v1")),
        ("status", super::text("not-decoded")),
        ("bytecode_offset", super::integer(offset)),
        ("cbor_bytes", super::integer(length)),
        ("entries", Arr(Vec::new())),
        ("compiler_version", Null),
        ("diagnostic", super::text("Metadata interpretation did not complete.")),
    ]);
    let decode = (|| -> Result<Vec<(CborValue, CborValue)>, String> {
        let mut reader = CborReader { bytes: &bytes[offset..suffix], offset: 0 };
        let value = reader.value(0).map_err(|error| error.to_string())?.ok_or("unexpected_break")?;
        if reader.offset != length { return Err("trailing_cbor_bytes".into()); }
        let CborValue::Map(entries) = value else { return Err("root_not_map".into()); };
        validate_cbor_maps(&CborValue::Map(entries.clone()))?;
        Ok(entries)
    })();
    match decode {
        Ok(entries) => {
            let partial = entries.iter().any(|(key, value)| matches!(key, CborValue::Array(_) | CborValue::Map(_)) || matches!(value, CborValue::Array(_) | CborValue::Map(_)));
            let compiler_version = entries.iter().find_map(|(key, value)| {
                if !matches!(key, CborValue::Text(text) if text == "solc") { return None; }
                match value {
                    CborValue::Bytes(bytes) if bytes.len() == 3 => Some(super::object(vec![
                        ("representation", super::text("release-bytes")),
                        ("value", super::text(&format!("{}.{}.{}", bytes[0], bytes[1], bytes[2]))),
                    ])),
                    CborValue::Text(text) if !text.is_empty() => Some(super::object(vec![
                        ("representation", super::text("prerelease-text")), ("value", super::text(text)),
                    ])),
                    _ => None,
                }
            }).unwrap_or(Null);
            let entry_json = Arr(entries.iter().map(|(key, value)| super::object(vec![
                ("key", solidity_scalar(key)), ("value", solidity_scalar(value)),
            ])).collect());
            let diagnostic = if partial {
                super::text("Nested containers are uninterpreted; their exact bytes remain at the recorded range in original bytecode.")
            } else { Null };
            if let crate::Json::Obj(fields) = &mut result {
                fields.insert("status".into(), super::text(if partial { "partial" } else { "decoded" }));
                fields.insert("entries".into(), entry_json);
                fields.insert("compiler_version".into(), compiler_version);
                fields.insert("diagnostic".into(), diagnostic);
            }
        }
        Err(code) => {
            let detail = if code == "repeated_map_key" { Some(super::object(vec![("key", super::text("duplicate"))])) }
                else if code == "nesting_exceeds_profile" { Some(super::object(vec![("max_depth", super::integer(64))])) }
                else { None };
            if let crate::Json::Obj(fields) = &mut result {
                fields.insert("diagnostic".into(), super::text(&code));
                if let Some(detail) = detail {
                    fields.insert("admission".into(), super::object(vec![("code", super::text(&code)), ("detail", detail)]));
                }
            }
        }
    }
    Some((offset, result))
}

fn decode_hex(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let start = bytes.iter().position(|byte| !byte.is_ascii_whitespace()).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| !byte.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(start);
    let mut value = &bytes[start..end];
    if value.starts_with(b"0x") || value.starts_with(b"0X") { value = &value[2..]; }
    if value.len() % 2 != 0 { return Err("Hex bytecode must contain an even number of hexadecimal digits".into()); }
    let mut decoded = Vec::with_capacity(value.len() / 2);
    for pair in value.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("Hex bytecode contains a non-hexadecimal character")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("Hex bytecode contains a non-hexadecimal character")?;
        decoded.push(((hi << 4) | lo) as u8);
    }
    Ok(decoded)
}

fn decode_instructions(bytes: &[u8], deadline: Instant) -> Result<Vec<Instruction>, String> {
    let mut result = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if offset & 0x0fff == 0 && Instant::now() >= deadline { return Err("EVM instruction decoding exceeded its selected CPU-time budget".into()); }
        let opcode = bytes[offset];
        let next = offset + 1;
        let width = if (0x60..=0x7f).contains(&opcode) { usize::from(opcode - 0x5f) } else { 0 };
        let available = bytes.len().saturating_sub(next).min(width);
        result.push(Instruction { offset, opcode, push: (width > 0).then_some((next, available)) });
        offset = next.saturating_add(width);
    }
    Ok(result)
}

fn read_push(bytes: &[u8], instruction: Instruction) -> Option<Vec<u8>> {
    let (start, size) = instruction.push?;
    if size == 0 { return None; }
    bytes.get(start..start.checked_add(size)?).map(|part| part.to_vec())
}

fn push_value(bytes: &[u8], instruction: Instruction) -> Option<u64> {
    let raw = read_push(bytes, instruction)?;
    if raw.len() > 8 { return None; }
    Some(raw.iter().fold(0u64, |value, byte| value.wrapping_shl(8) | u64::from(*byte)))
}

fn selector_input_precedes(instructions: &[Instruction], eq_index: usize) -> bool {
    let begin = eq_index.saturating_sub(28);
    let window = &instructions[begin..eq_index];
    let calldata = window.iter().any(|item| item.opcode == 0x35);
    let selector_transform = window.iter().any(|item| matches!(item.opcode, 0x1c | 0x04 | 0x16 | 0x1b));
    calldata && selector_transform
}

fn branch_destination(bytes: &[u8], instructions: &[Instruction], branch_index: usize) -> Option<usize> {
    let end = (branch_index + 9).min(instructions.len());
    for index in branch_index + 1..end {
        let current = instructions[index];
        if current.opcode == 0x57 {
            for prior in (branch_index + 1..index).rev().take(4) {
                if let Some(value) = push_value(bytes, instructions[prior]) {
                    return usize::try_from(value).ok();
                }
            }
            return None;
        }
        if matches!(current.opcode, 0x56 | 0x5b | 0xf3 | 0xfd | 0xfe) { return None; }
    }
    None
}

fn function_shape(
    bytes: &[u8],
    instructions: &[Instruction],
    start: usize,
    next_function: Option<usize>,
) -> (Option<String>, Option<String>) {
    let mut offsets = BTreeSet::new();
    let mut has_sload = false;
    let mut has_write = false;
    let mut has_external = false;
    let mut has_static_call = false;
    let mut has_environment = false;
    let mut has_callvalue = false;
    let mut cursor = instructions.iter().position(|item| item.offset == start).unwrap_or(instructions.len());
    let stop_offset = next_function.unwrap_or(usize::MAX);
    let mut visited = 0usize;
    while cursor < instructions.len() && visited < 512 && instructions[cursor].offset < stop_offset {
        let ins = instructions[cursor];
        visited += 1;
        if ins.opcode == 0x35 {
            for prior in (cursor.saturating_sub(4)..cursor).rev() {
                if let Some(value) = push_value(bytes, instructions[prior]) {
                    if value >= 4 && value <= 4096 && (value - 4) % 32 == 0 { offsets.insert(value); }
                    break;
                }
                if instructions[prior].opcode == 0x5b { break; }
            }
        }
        match ins.opcode {
            0x54 | 0x5c => has_sload = true,
            0x55 | 0x5d | 0xf0 | 0xf5 => has_write = true,
            0xf1 | 0xf2 | 0xf4 | 0xf8 => has_external = true,
            0xfa => has_static_call = true,
            0xa0..=0xa4 => has_write = true,
            0x34 => has_callvalue = true,
            0x30..=0x33 | 0x3a | 0x3b | 0x3f..=0x4a => has_environment = true,
            _ => {}
        }
        if matches!(ins.opcode, 0x00 | 0xf3 | 0xfd | 0xfe) { break; }
        cursor += 1;
    }
    let argument_count = offsets.iter().map(|offset| ((offset - 4) / 32 + 1) as usize).max();
    let arguments = argument_count.map(|count| format!("{count} statically observed calldata word(s); ABI types and dynamic arguments are unresolved"));
    let nonpayable_guard = has_nonpayable_guard_in_range(instructions, start, stop_offset);
    let mutability = if has_write {
        if nonpayable_guard { Some("nonpayable".to_string()) } else { None }
    } else if has_sload || has_static_call {
        Some("view".to_string())
    } else if has_external {
        None
    } else if has_environment {
        Some("view".to_string())
    } else if has_callvalue && !nonpayable_guard {
        Some("payable".to_string())
    } else {
        Some("pure".to_string())
    };
    (arguments, mutability)
}

fn has_nonpayable_guard_in_range(instructions: &[Instruction], start: usize, stop_offset: usize) -> bool {
    let begin = instructions.partition_point(|item| item.offset < start);
    let end = instructions[begin..].partition_point(|item| item.offset < stop_offset) + begin;
    for index in begin..end {
        if instructions[index].opcode != 0x34 { continue; }
        let stop = (index + 9).min(end);
        let mut has_iszero = false;
        for item in &instructions[index + 1..stop] {
            if item.opcode == 0x15 { has_iszero = true; }
            if item.opcode == 0x57 && has_iszero { return true; }
            if matches!(item.opcode, 0x56 | 0x5b | 0xf3 | 0xfd | 0xfe) { break; }
        }
    }
    false
}

fn selector_candidates(bytes: &[u8], deadline: Instant) -> Result<Vec<Json>, String> {
    let instructions = decode_instructions(bytes, deadline)?;
    let mut found = BTreeMap::<String, (usize, usize)>::new();
    for (index, ins) in instructions.iter().enumerate() {
        if index % 1024 == 0 && Instant::now() >= deadline { return Err("EVM analysis exceeded its selected CPU-time budget".into()); }
        let equality = ins.opcode == 0x14 || (ins.opcode == 0x18 && instructions.get(index + 1).is_some_and(|next| next.opcode == 0x15));
        if !equality || !selector_input_precedes(&instructions, index) { continue; }
        let begin = index.saturating_sub(16);
        let selector = instructions[begin..index].iter().rev().take_while(|candidate| !matches!(candidate.opcode, 0x56 | 0x57 | 0x5b))
            .find(|candidate| candidate.opcode == 0x63);
        let Some(selector_ins) = selector.copied() else { continue };
        let Some(raw_selector) = read_push(bytes, selector_ins) else { continue };
        if raw_selector.len() != 4 { continue; }
        let Some(destination) = branch_destination(bytes, &instructions, index) else { continue };
        if destination >= bytes.len() { continue; }
        let selector = format!("0x{}", super::hex(&raw_selector));
        found.entry(selector).or_insert((destination, selector_ins.offset));
    }
    let mut functions = Vec::with_capacity(found.len());
    let mut destinations: Vec<usize> = found.values().map(|(destination, _)| *destination).collect();
    destinations.sort_unstable();
    destinations.dedup();
    for (selector, (destination, _selector_offset)) in found {
        let next = destinations.iter().copied().find(|candidate| *candidate > destination);
        let (arguments, mutability) = function_shape(bytes, &instructions, destination, next);
        functions.push(super::object(vec![
            ("selector", super::text(&selector)),
            ("bytecode_offset", super::integer(destination)),
            ("dispatch", super::text("abi")),
            ("inferred_arguments", arguments.map(|value| super::text(&value)).unwrap_or(Null)),
            ("inferred_state_mutability", mutability.map(|value| super::text(&value)).unwrap_or(Null)),
        ]));
    }
    Ok(functions)
}

pub(super) fn inspect(args: &Json) -> Result<Json, String> {
    let path = super::field_text(args, "path")?;
    let encoding = super::field_text(args, "encoding")?;
    if !matches!(encoding, "raw" | "hex") { return Err("encoding must be raw or hex".into()); }
    let input_max = limit(args, "input_bytes", 4 * 1024 * 1024)?;
    let output_max = limit(args, "output_bytes", 16 * 1024 * 1024)?;
    let diagnostic_max = limit(args, "diagnostic_bytes", 1024 * 1024)?;
    let file_max = limit(args, "file_bytes", output_max)?;
    let address_space_max = limit(args, "address_space_bytes", 3 * 1024 * 1024 * 1024usize)?;
    let cpu_seconds = limit(args, "cpu_seconds", 30)?;
    let timeout_ms = match args.get("timeout_ms") {
        Err(_) => 30_000u64,
        Ok(crate::Json::Num(value)) | Ok(crate::Json::Str(value)) => value.parse::<u64>().map_err(|_| "timeout_ms must be an integer from 1 to 2147483647")?,
        _ => return Err("timeout_ms must be an integer from 1 to 2147483647".into()),
    };
    if timeout_ms == 0 || timeout_ms > i32::MAX as u64 { return Err("timeout_ms must be an integer from 1 to 2147483647".into()); }
    let analysis_millis = timeout_ms.min((cpu_seconds as u64).saturating_mul(1000)).max(1);
    let deadline = Instant::now() + Duration::from_millis(analysis_millis);
    let carrier = super::read_regular_file(path, input_max.min(file_max))?;
    let bytecode = if encoding == "raw" { carrier.clone() } else { decode_hex(&carrier)? };
    if bytecode.len() > output_max { return Err(format!("Selected bytecode exceeds producer_limits.output_bytes={output_max}")); }
    let estimated_working_bytes = bytecode.len().saturating_mul(std::mem::size_of::<Instruction>().saturating_add(4));
    if estimated_working_bytes > address_space_max { return Err(format!("Selected bytecode exceeds producer_limits.address_space_bytes={address_space_max} for bounded instruction decoding")); }
    let digest = super::sha256(&bytecode);
    let metadata = metadata_trailer(&bytecode);
    let executable_end = metadata.as_ref().map(|(offset, _)| *offset).unwrap_or(bytecode.len());
    let function_items = selector_candidates(&bytecode[..executable_end], deadline)?;
    let function_count = function_items.len();
    let metadata_value = metadata.map(|(_, metadata)| metadata).unwrap_or_else(unavailable_metadata);
    let metadata_status = metadata_value.get("status").cloned().unwrap_or(Null);
    let mut normalized = super::object(vec![
        ("artifact", super::object(vec![
            ("path", super::text(path)),
            ("sha256", super::text(&digest)),
            ("bytes", super::integer(bytecode.len())),
            ("encoding", super::text(encoding)),
        ])),
        ("bytecode", super::object(vec![
            ("sha256", super::text(&digest)),
            ("bytes", super::integer(bytecode.len())),
            ("hex", super::text(&super::hex(&bytecode))),
            ("digest_algorithm", super::text("sha256")),
            ("kind", super::text("unknown")),
            ("deployment_authenticity", super::text("unknown")),
            ("hardfork", super::text("unknown")),
            ("metadata", metadata_value),
        ])),
        ("evidence_kind", super::text("inferred")),
        ("functions", Arr(function_items)),
        ("discovery_completeness", super::text("unknown")),
        ("runtime_execution", super::text("not-performed")),
        ("diagnostics", super::object(vec![
            ("stdout", super::text("")),
            ("stderr", super::text("")),
            ("truncated", Bool(false)),
        ])),
        ("limitations", super::strings(vec![
            "The static dispatcher recognizer follows selector calldata loads, word extraction, equality tests and nearby conditional branches. Computed, obfuscated, binary-search and indirect dispatch forms can remain undiscovered.".into(),
            "Argument descriptions and state-mutability labels are conservative static inferences; selector signatures, ABI types, compiler identity, deployment authenticity, hardfork, and runtime behavior are not established.".into(),
            format!("Local parsing applies producer_limits.input_bytes={input_max}, file_bytes={file_max}, output_bytes={output_max}, diagnostic_bytes={diagnostic_max}, address_space_bytes={address_space_max}, and cpu_seconds={cpu_seconds}, plus timeout_ms={timeout_ms} to bounded decoding."),
        ])),
    ]);
    let serialized = normalized.string();
    if serialized.len() > output_max { return Err(format!("Complete EVM report exceeds producer_limits.output_bytes={output_max}")); }
    let carrier_sha = super::sha256(&carrier);
    let complete = super::evidence_with_confidence(
        path, "file", None, &carrier_sha,
        "local-evm-interface", "Local EVM interface reader", super::Null,
        "inspect_evm_interface", super::parameter_copy(args, &["detail"]), normalized.clone(),
        vec!["Candidates are derived from static bytecode structure and do not prove a deployed interface.".into()],
        vec![super::object(vec![("kind", super::text("artifact-path")), ("path", super::text(path))])],
        "inferred",
    );
    let complete_bytes = complete.string().len();
    let complete_id = complete.get("evidence_id")?.text()?.to_string();
    if !retain(&complete_id, &complete, complete_bytes) { return Ok(complete); }
    if let crate::Json::Obj(fields) = &mut normalized {
        fields.insert("retained_summary".into(), super::object(vec![
            ("kind", super::text("summary")),
            ("view", super::object(vec![("kind", super::text("evm-interface"))])),
            ("parent_operation", super::text("inspect_evm_interface")),
            ("parent_evidence_id", super::text(&complete_id)),
            ("bytecode_bytes", super::integer(bytecode.len())),
            ("function_count", super::integer(function_count)),
            ("discovery_completeness", super::text("unknown")),
            ("runtime_execution", super::text("not-performed")),
            ("metadata_status", metadata_status),
        ]));
    }
    let summarized = super::evidence_with_confidence(
        path, "file", None, &carrier_sha,
        "local-evm-interface", "Local EVM interface reader", super::Null,
        "inspect_evm_interface", super::parameter_copy(args, &["detail"]), normalized,
        vec!["Candidates are derived from static bytecode structure and do not prove a deployed interface.".into()],
        vec![super::object(vec![("kind", super::text("artifact-path")), ("path", super::text(path))])],
        "inferred",
    );
    if summarized.string().len() > output_max { return Err(format!("Complete EVM report with retained summary exceeds producer_limits.output_bytes={output_max}")); }
    Ok(summarized)
}

