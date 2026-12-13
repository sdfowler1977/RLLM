//! Structural comparison of two images.
//! The comparison works on functions rather than on bytes: functions are
//! discovered in both images, matched by name where a name exists and by order
//! otherwise, and scored with a similarity over the decoded instruction
//! shapes. Added, removed and changed functions are reported with that score.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::binary_decode::{self, Instruction, Isa};
use super::binary_functions::{self, Discovery, FunctionRecord, Region};

/// One function in the comparison.
#[derive(Clone, Debug, PartialEq)]
pub struct FunctionDiff {
    pub name: String,
    pub status: String,
    pub similarity: f64,
    pub left_address: Option<u64>,
    pub right_address: Option<u64>,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub detail: String,
}

/// The comparison of two images.
#[derive(Clone, Debug)]
pub struct DiffReport {
    pub added: Vec<FunctionDiff>,
    pub removed: Vec<FunctionDiff>,
    pub changed: Vec<FunctionDiff>,
    pub identical: Vec<FunctionDiff>,
    pub left_format: String,
    pub right_format: String,
    pub left_functions: usize,
    pub right_functions: usize,
    pub truncated: bool,
    pub cap: Option<&'static str>,
}

fn shape(instruction: &Instruction) -> String {
    let kinds: Vec<&str> = instruction.operands.iter().map(|operand| operand.kind.name()).collect();
    format!("{}:{}", instruction.mnemonic, kinds.join(","))
}

/// The Sørensen-Dice similarity of two instruction shape multisets.
pub fn shape_similarity(left: &[String], right: &[String]) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }
    let mut used = vec![false; right.len()];
    let mut hits = 0usize;
    for item in left {
        for (index, other) in right.iter().enumerate() {
            if !used[index] && item == other {
                used[index] = true;
                hits += 1;
                break;
            }
        }
    }
    let total = left.len() + right.len();
    if total == 0 {
        return 1.0;
    }
    2.0 * hits as f64 / total as f64
}

fn address_to_offset(regions: &[Region], address: u64) -> Option<u64> {
    for region in regions {
        if address >= region.address && address - region.address < region.size {
            return Some(region.offset + (address - region.address));
        }
    }
    None
}

fn function_shapes(bytes: &[u8], discovery: &Discovery, record: &FunctionRecord, isa: Isa) -> Option<Vec<String>> {
    let offset = address_to_offset(&discovery.container.regions, record.address)?;
    let start = offset as usize;
    let length = record.size.max(1) as usize;
    let end = start.checked_add(length)?.min(bytes.len());
    if start >= end {
        return Some(Vec::new());
    }
    let decoded = binary_decode::decode(isa, &bytes[start..end], record.address, binary_decode::DECODE_LIMIT);
    Some(decoded.instructions.iter().filter(|instruction| instruction.flow != binary_decode::Flow::Data).map(shape).collect())
}

fn match_name(name: &str) -> String {
    match super::binary_demangle::demangle(name).demangled {
        Some(text) if !text.is_empty() && text != name => text,
        _ => name.to_string(),
    }
}

/// Compares two images function by function.
pub fn diff(left: &[u8], right: &[u8], isa_hint: Option<Isa>) -> DiffReport {
    let left_discovery = binary_functions::discover(left, isa_hint);
    let right_discovery = binary_functions::discover(right, isa_hint);
    let isa = left_discovery.container.isa.or(right_discovery.container.isa).unwrap_or(Isa::X86_64);
    let mut report = DiffReport {
        added: Vec::new(),
        removed: Vec::new(),
        changed: Vec::new(),
        identical: Vec::new(),
        left_format: left_discovery.container.format.clone(),
        right_format: right_discovery.container.format.clone(),
        left_functions: left_discovery.functions.len(),
        right_functions: right_discovery.functions.len(),
        truncated: left_discovery.truncated || right_discovery.truncated,
        cap: left_discovery.cap.or(right_discovery.cap),
    };
    // Match by name first.
    let mut left_matched = vec![false; left_discovery.functions.len()];
    let mut right_matched = vec![false; right_discovery.functions.len()];
    for (left_index, left_record) in left_discovery.functions.iter().enumerate() {
        let key = match_name(&left_record.name);
        if key.starts_with("sub_") {
            continue;
        }
        for (right_index, right_record) in right_discovery.functions.iter().enumerate() {
            if right_matched[right_index] {
                continue;
            }
            if match_name(&right_record.name) != key {
                continue;
            }
            left_matched[left_index] = true;
            right_matched[right_index] = true;
            report.changed.push(compare(left, right, &left_discovery, &right_discovery, left_record, right_record, isa));
            break;
        }
    }
    // The remaining functions are matched by order.
    let mut left_order = left_discovery.functions.iter().enumerate().filter(|(index, _)| !left_matched[*index]).map(|(_, record)| record);
    let mut right_order = right_discovery.functions.iter().enumerate().filter(|(index, _)| !right_matched[*index]).map(|(_, record)| record);
    loop {
        let left_record = match left_order.next() {
            Some(record) => record,
            None => break,
        };
        let right_record = match right_order.next() {
            Some(record) => record,
            None => break,
        };
        report.changed.push(compare(left, right, &left_discovery, &right_discovery, left_record, right_record, isa));
    }
    for (index, record) in left_discovery.functions.iter().enumerate() {
        if !left_matched[index] {
            report.removed.push(FunctionDiff {
                name: record.name.clone(),
                status: "removed".to_string(),
                similarity: 0.0,
                left_address: Some(record.address),
                right_address: None,
                left_size: Some(record.size),
                right_size: None,
                detail: "the function exists only in the left image".to_string(),
            });
        }
    }
    for (index, record) in right_discovery.functions.iter().enumerate() {
        if !right_matched[index] {
            report.added.push(FunctionDiff {
                name: record.name.clone(),
                status: "added".to_string(),
                similarity: 0.0,
                left_address: None,
                right_address: Some(record.address),
                left_size: None,
                right_size: Some(record.size),
                detail: "the function exists only in the right image".to_string(),
            });
        }
    }
    let mut identical = Vec::new();
    let mut changed = Vec::new();
    for entry in report.changed.drain(..) {
        if entry.similarity >= 1.0 {
            identical.push(entry);
        } else {
            changed.push(entry);
        }
    }
    report.identical = identical;
    report.changed = changed;
    report.added.sort_by(|left, right| left.name.cmp(&right.name));
    report.removed.sort_by(|left, right| left.name.cmp(&right.name));
    report
}

fn compare(left: &[u8], right: &[u8], left_discovery: &Discovery, right_discovery: &Discovery, left_record: &FunctionRecord, right_record: &FunctionRecord, isa: Isa) -> FunctionDiff {
    let left_shapes = function_shapes(left, left_discovery, left_record, isa).unwrap_or_default();
    let right_shapes = function_shapes(right, right_discovery, right_record, isa).unwrap_or_default();
    let similarity = shape_similarity(&left_shapes, &right_shapes);
    let detail = if similarity >= 1.0 {
        "the decoded instruction shapes are identical".to_string()
    } else {
        format!("{} of {} left instruction shapes are shared", (similarity * (left_shapes.len() + right_shapes.len()) as f64 / 2.0).round() as u64, left_shapes.len().max(right_shapes.len()))
    };
    FunctionDiff {
        name: if left_record.name.starts_with("sub_") { right_record.name.clone() } else { left_record.name.clone() },
        status: if similarity >= 1.0 { "identical".to_string() } else { "changed".to_string() },
        similarity,
        left_address: Some(left_record.address),
        right_address: Some(right_record.address),
        left_size: Some(left_record.size),
        right_size: Some(right_record.size),
        detail,
    }
}

fn diff_json(entry: &FunctionDiff) -> Json {
    obj(vec![
        ("name", s(&entry.name)),
        ("status", s(&entry.status)),
        ("similarity", s(&format!("{:.4}", entry.similarity))),
        ("left_address", match entry.left_address { Some(address) => n(address), None => Null }),
        ("right_address", match entry.right_address { Some(address) => n(address), None => Null }),
        ("left_size", match entry.left_size { Some(size) => n(size), None => Null }),
        ("right_size", match entry.right_size { Some(size) => n(size), None => Null }),
        ("detail", s(&entry.detail)),
    ])
}

fn side_bytes(a: &Json, keys: &[&str]) -> Result<Vec<u8>> {
    let hex_text = binary_decode::field_text(a, keys[0]);
    if !hex_text.is_empty() {
        return unhex(&hex_text);
    }
    let path = binary_decode::field_text(a, keys[1]);
    if !path.is_empty() {
        return read(&path);
    }
    Err(format!("Binary diff requires {} or {}", keys[0], keys[1]))
}

/// The binary diff operation exposed as a tool.
pub fn diff_operation(a: &Json) -> Result<Json> {
    let left = match get(a, "left") {
        Json::Obj(_) => side_bytes(get(a, "left"), &["bytes", "path"])?,
        _ => side_bytes(a, &["left_bytes", "left_path"])?,
    };
    let right = match get(a, "right") {
        Json::Obj(_) => side_bytes(get(a, "right"), &["bytes", "path"])?,
        _ => side_bytes(a, &["right_bytes", "right_path"])?,
    };
    let isa = {
        let name = binary_decode::field_text(a, "isa");
        if name.is_empty() || name == "auto" {
            None
        } else {
            Some(binary_decode::Isa::from_name(&name).ok_or_else(|| format!("Unsupported instruction set {name}"))?)
        }
    };
    let report = diff(&left, &right, isa);
    let average = if report.identical.is_empty() && report.changed.is_empty() {
        0.0
    } else {
        let total: f64 = report.identical.iter().map(|entry| entry.similarity).sum::<f64>() + report.changed.iter().map(|entry| entry.similarity).sum::<f64>();
        total / (report.identical.len() + report.changed.len()) as f64
    };
    Ok(obj(vec![
        ("left_format", s(&report.left_format)),
        ("right_format", s(&report.right_format)),
        ("left_functions", n(report.left_functions as u64)),
        ("right_functions", n(report.right_functions as u64)),
        ("added", n(report.added.len() as u64)),
        ("removed", n(report.removed.len() as u64)),
        ("changed", n(report.changed.len() as u64)),
        ("identical", n(report.identical.len() as u64)),
        ("average_similarity", s(&format!("{average:.4}"))),
        ("truncated", Bool(report.truncated)),
        ("cap", match report.cap { Some(reason) => s(reason), None => Null }),
        ("added_functions", Arr(report.added.iter().map(diff_json).collect())),
        ("removed_functions", Arr(report.removed.iter().map(diff_json).collect())),
        ("changed_functions", Arr(report.changed.iter().map(diff_json).collect())),
        ("identical_functions", Arr(report.identical.iter().map(diff_json).collect())),
    ]))
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "binary_diff" => diff_operation(a),
        _ => Err("Unknown binary analysis operation".into()),
    }
}
