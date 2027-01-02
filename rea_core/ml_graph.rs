//! Operators, tensors, shapes, keyword lists, and thresholds in flatbuffer
//! model graphs (file identifier TFL3) and protobuf model graphs, plus
//! GGUF and safetensors tensor declarations.
use super::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &["inspect_model_artifact"];

const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_MAP: u64 = 1 << 33;
const MAX_ITEMS: usize = 100_000;
const MAX_TERMS: usize = 4_096;
const MAX_NAME: usize = 65_536;
const MAX_DEPTH: u32 = 32;
const MAX_FILTER_BYTES: usize = 1024 * 1024;
const MAX_VALUE_COPY: usize = 1024 * 1024;
const WORK_BUDGET: Duration = Duration::from_secs(30);

thread_local! {
    static WORK_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

fn start_deadline() {
    WORK_DEADLINE.with(|slot| slot.set(Some(Instant::now() + WORK_BUDGET)));
}

fn clear_deadline() {
    WORK_DEADLINE.with(|slot| slot.set(None));
}

fn check_work() -> Result<()> {
    let expired = WORK_DEADLINE.with(|slot| slot.get().is_some_and(|deadline| Instant::now() >= deadline));
    if expired {
        Err("Model inspection stopped because the operation deadline was reached.".into())
    } else {
        Ok(())
    }
}

fn reject_unbounded_file(len: u64) -> Result<()> {
    if len > MAX_MAP {
        return Err(format!("Model file is {len} bytes, above the {MAX_MAP} byte map bound for graph inspection"));
    }
    Ok(())
}

fn scaled_index(start: usize, index: usize, stride: usize) -> Result<usize> {
    check_work()?;
    let step = index.checked_mul(stride).ok_or("vector index overflow")?;
    start.checked_add(step).ok_or_else(|| "vector index overflow".into())
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "inspect_model_artifact" => inspect_model_artifact(args),
        other => Err(format!("Unknown tool {other}")),
    }
}

fn inspect_model_artifact(args: &Json) -> Result<Json> {
    let Obj(map) = args else {
        return Err("inspect_model_artifact expects an object".into());
    };
    for key in map.keys() {
        if !matches!(key.as_str(), "path" | "hash" | "detail" | "view") {
            return Err(format!("unexpected field {key}"));
        }
    }
    let path = match map.get("path") {
        Some(Str(value)) => value.as_str(),
        Some(_) => return Err("path must be text".into()),
        None => return Err("path is required".into()),
    };
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err("path must be a non-empty local path without NUL".into());
    }
    if !is_absolute(path) {
        return Err("path must be an absolute local filesystem path".into());
    }
    let hash = match map.get("hash") {
        None => "header",
        Some(Str(value)) if value == "header" || value == "full" => value.as_str(),
        Some(Str(_)) => return Err("hash must be header or full".into()),
        Some(_) => return Err("hash must be text".into()),
    };
    let detail = match map.get("detail") {
        None => "summary",
        Some(Str(value)) if value == "summary" || value == "complete" => value.as_str(),
        Some(Str(_)) => return Err("detail must be summary or complete".into()),
        Some(_) => return Err("detail must be text".into()),
    };
    let view = match map.get("view") {
        None => None,
        Some(value) => Some(parse_view(value)?),
    };
    if view.is_some() && detail == "complete" {
        return Err("view selects summary delivery; omit view to request complete Evidence".into());
    }
    let opened = open_model(path)?;
    let data = opened.as_slice();
    let mut model = decode_model(path, data)?;
    let (header_sha, header_len) = structural_hash(data, &model.payloads)?;
    let full_sha = if hash == "full" {
        Some(sha256_hex(data))
    } else {
        None
    };
    if opened.mapped.is_some() {
        model.limitations.push("The file exceeds the eager read bound, so inspection mapped it and did not copy payload bytes into the process heap.".into());
    }
    model.limitations.insert(0, "Tensor payload values were not interpreted and no inference was run.".into());
    model.limitations.insert(1, "Keyword lists are embedded text collections, string tensors, and label-named values. Separate label files beside the model are not opened.".into());
    model.limitations.insert(2, "Thresholds are numeric fields whose names contain threshold or thresh, including numeric arrays and tensors with those names. Quantization ranges stay on each tensor.".into());
    model.limitations.insert(3, "Declarations and payloads share one container, so header_sha256 covers the structural bytes with payload ranges removed. sha256 is present only when hash is full.".into());
    if model.tensors.iter().any(|tensor| tensor.is_initializer && tensor.byte_length.is_none()) {
        model.limitations.push("Some initializer byte lengths are unknown, so header_sha256 still covers those bytes.".into());
    }
    let scope = if hash == "full" { "full-file" } else { "header" };
    let file_size = data.len() as u64;
    let bytes_read = if opened.mapped.is_some() && hash != "full" { header_len } else { file_size };
    let artifact = artifact_json(path, file_size, bytes_read, &header_sha, header_len, full_sha, scope);
    if let Some(view) = view {
        render_view(&model, &artifact, &view)
    } else if detail == "complete" {
        Ok(render_complete(&model, &artifact))
    } else {
        Ok(render_summary(&model, &artifact))
    }
}

fn is_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    if matches!(b.first(), Some(b'/' | b'\\')) {
        return true;
    }
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')
}

struct Opened {
    bytes: Vec<u8>,
    mapped: Option<MappedFile>,
}

impl Opened {
    fn as_slice(&self) -> &[u8] {
        if let Some(mapped) = &self.mapped {
            mapped.as_slice()
        } else {
            &self.bytes
        }
    }
}

fn open_model(path: &str) -> Result<Opened> {
    let meta = std::fs::metadata(path).map_err(|error| format!("Cannot read model file: {error}"))?;
    if !meta.is_file() {
        return Err("Model path is not a regular file".into());
    }
    let len = meta.len();
    reject_unbounded_file(len)?;
    if len <= MAX_FILE {
        let mut file = File::open(path).map_err(|error| format!("Cannot read model file: {error}"))?;
        return Ok(Opened { bytes: read_capped(&mut file, len, MAX_FILE)?, mapped: None });
    }
    if len > isize::MAX as u64 {
        return Err(format!("Model file is {len} bytes, above the addressable map for graph inspection"));
    }
    Ok(Opened { bytes: Vec::new(), mapped: Some(map_file(path, len)?) })
}

struct MappedFile {
    view: *mut u8,
    len: usize,
    mapping: isize,
    _file: File,
}

impl MappedFile {
    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.view, self.len) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        unsafe { release_map(self.view, self.len, self.mapping) }
    }
}

#[cfg(windows)]
fn map_file(path: &str, len: u64) -> Result<MappedFile> {
    use std::os::windows::io::AsRawHandle;
    extern "system" {
        fn CreateFileMappingW(file: isize, attrs: *const u8, protect: u32, high: u32, low: u32, name: *const u16) -> isize;
        fn MapViewOfFile(mapping: isize, access: u32, high: u32, low: u32, bytes: usize) -> *mut u8;
        fn CloseHandle(handle: isize) -> i32;
    }
    let file = File::open(path).map_err(|error| format!("Cannot read model file: {error}"))?;
    let handle = file.as_raw_handle() as isize;
    let mapping = unsafe { CreateFileMappingW(handle, std::ptr::null(), 0x02, (len >> 32) as u32, len as u32, std::ptr::null()) };
    if mapping == 0 {
        return Err("Cannot map model file for inspection".into());
    }
    let view = unsafe { MapViewOfFile(mapping, 0x04, 0, 0, 0) };
    if view.is_null() {
        unsafe { CloseHandle(mapping); }
        return Err("Cannot map model file for inspection".into());
    }
    Ok(MappedFile { view, len: len as usize, mapping, _file: file })
}

#[cfg(windows)]
unsafe fn release_map(view: *mut u8, _len: usize, mapping: isize) {
    extern "system" {
        fn UnmapViewOfFile(view: *const u8) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    UnmapViewOfFile(view);
    CloseHandle(mapping);
}

#[cfg(unix)]
fn map_file(path: &str, len: u64) -> Result<MappedFile> {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    }
    let file = File::open(path).map_err(|error| format!("Cannot read model file: {error}"))?;
    let view = unsafe { mmap(std::ptr::null_mut(), len as usize, 1, 2, file.as_raw_fd(), 0) };
    if view.is_null() || view == usize::MAX as *mut u8 {
        return Err("Cannot map model file for inspection".into());
    }
    Ok(MappedFile { view, len: len as usize, mapping: 0, _file: file })
}

#[cfg(unix)]
unsafe fn release_map(view: *mut u8, len: usize, _mapping: isize) {
    extern "C" {
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }
    munmap(view, len);
}

fn read_capped<R: Read>(file: &mut R, claimed: u64, max_file: u64) -> Result<Vec<u8>> {
    if claimed > max_file {
        return Err(format!(
            "Model file is {claimed} bytes, above the {max_file} byte read bound for graph inspection"
        ));
    }
    let cap = max_file.checked_add(1).ok_or("read bound overflow")?;
    let mut data = Vec::new();
    file.take(cap).read_to_end(&mut data).map_err(|error| format!("Cannot read model file: {error}"))?;
    if data.len() as u64 > max_file {
        return Err(format!(
            "Model file is {} bytes, above the {max_file} byte read bound for graph inspection",
            data.len()
        ));
    }
    if data.len() as u64 != claimed {
        return Err("Model file length changed while it was read".into());
    }
    Ok(data)
}

fn extension(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn decode_model(path: &str, data: &[u8]) -> Result<Model> {
    start_deadline();
    let result = decode_model_body(path, data);
    clear_deadline();
    result
}

fn decode_model_body(path: &str, data: &[u8]) -> Result<Model> {
    if data.len() >= 8 && &data[4..8] == b"TFL3" {
        return parse_tflite(data);
    }
    if data.starts_with(b"GGUF") {
        return parse_gguf(data);
    }
    let ext = extension(path);
    if ext == "safetensors" {
        return parse_safetensors(data);
    }
    if looks_like_zip_model(data) && !looks_like_safetensors_header(data) {
        use crate::evidence_bundle::admission;
        return Err(admission::unsupported_target(
            "inspect_model_artifact",
            path,
            "PyTorch pickle/ZIP model deserialization is unsupported; supply GGUF or safetensors instead",
            None,
        ));
    }
    if ext == "tflite" || ext == "lite" {
        return Err("flatbuffer model identifier is not TFL3".into());
    }
    match parse_onnx(data) {
        Ok(model) => Ok(model),
        Err(error) if ext == "onnx" || ext == "ort" || ext == "pb" => Err(error),
        Err(_) => Err("Unrecognized model container. This reader accepts TFL3 flatbuffer model graphs, protobuf model graphs, GGUF declarations, and safetensors declarations.".into()),
    }
}

fn looks_like_zip_model(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06")
}

fn looks_like_safetensors_header(data: &[u8]) -> bool {
    if data.len() < 9 {
        return false;
    }
    let header_len = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    if header_len == 0 || header_len > 32 * 1024 * 1024 {
        return false;
    }
    let Some(end) = 8u64.checked_add(header_len) else {
        return false;
    };
    if end as usize > data.len() {
        return false;
    }
    data.get(8) == Some(&b'{')
}

fn note_numeric_meta(model: &mut Model, key: &str, value: &Json) -> Result<()> {
    if is_threshold_key(key) {
        match value {
            Num(raw) => add_threshold(model, format!("metadata:{key}"), key.to_string(), Num(raw.clone()), "text")?,
            Str(text) => note_threshold_text(model, "metadata", key, text)?,
            Arr(items) => {
                let mut numbers = Vec::new();
                let mut complete = true;
                for item in items {
                    match item {
                        Num(raw) => numbers.push(Num(raw.clone())),
                        Str(text) => {
                            if let Some(number) = parse_number(text) {
                                numbers.push(number);
                            } else {
                                complete = false;
                            }
                        }
                        _ => complete = false,
                    }
                }
                if !items.is_empty() && (!complete || numbers.is_empty()) {
                    model.threshold_coverage = "partial";
                    model.limitations.push(format!("metadata {key} has values that were not decoded as thresholds"));
                }
                note_number_list(model, &format!("metadata:{key}"), key, &numbers, "array")?;
            }
            _ => {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("metadata {key} is a threshold whose value was not decoded"));
            }
        }
    }
    if let Str(text) = value {
        if is_label_key(key) {
            if let TermList::Yes(terms) = text_terms(text.as_bytes()) {
                add_words(model, format!("metadata:{key}"), terms)?;
            }
        }
    }
    Ok(())
}

fn note_label_terms(model: &mut Model, key: &str, parsed: &MetaValue) -> Result<()> {
    if parsed.element_type.as_deref() != Some("STRING") || !is_label_key(key) {
        return Ok(());
    }
    let count = parsed.element_count.unwrap_or(0);
    if count == 0 {
        return Ok(());
    }
    if !parsed.string_terms_complete {
        model.keyword_coverage = "partial";
        model.limitations.push(format!("metadata {key} has {count} terms, above the {MAX_TERMS} term bound; the retained list is incomplete"));
        if !parsed.string_terms.is_empty() {
            push_item(&mut model.keywords, Words {
                source: format!("metadata:{key}"),
                terms: parsed.string_terms.clone(),
                preview_complete: false,
            }, "keyword lists")?;
        }
        return Ok(());
    }
    add_words(model, format!("metadata:{key}"), parsed.string_terms.clone())
}

fn declare_graph(model: &mut Model, name: &str) -> Result<()> {
    let tensors = model.tensors.len();
    push_item(
        &mut model.graphs,
        Graph { name: name.into(), inputs: Vec::new(), outputs: Vec::new(), ops: 0, tensors },
        "graphs",
    )
}

struct Gguf<'a> {
    data: &'a [u8],
    at: usize,
    be: bool,
    work: usize,
}

impl<'a> Gguf<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(len).ok_or("GGUF offset overflow")?;
        let bytes = self.data.get(self.at..end).ok_or("GGUF metadata or tensor table is incomplete")?;
        self.at = end;
        Ok(bytes)
    }
    fn n(&mut self, len: usize) -> Result<u64> {
        let bytes = self.take(len)?;
        Ok(if self.be {
            bytes.iter().fold(0u64, |value, byte| (value << 8) | *byte as u64)
        } else {
            bytes.iter().enumerate().fold(0u64, |value, (index, byte)| value | ((*byte as u64) << (index * 8)))
        })
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(self.n(4)? as u32)
    }
    fn string(&mut self) -> Result<String> {
        let len = self.n(8)?;
        if len > MAX_NAME as u64 {
            return Err(format!("GGUF string length {len} exceeds {MAX_NAME}"));
        }
        let bytes = self.take(len as usize)?;
        std::str::from_utf8(bytes).map(|text| text.to_string()).map_err(|_| "GGUF string is not UTF-8".into())
    }
    fn meta_value(&mut self, kind: u32, depth: u32) -> Result<MetaValue> {
        if self.work >= MAX_ITEMS {
            return Err(format!("GGUF metadata values exceed {MAX_ITEMS}"));
        }
        self.work += 1;
        if depth > 8 {
            return Err("GGUF metadata nesting exceeds 8".into());
        }
        let type_name = gguf_meta_type(kind)?;
        match kind {
            0 | 2 | 4 | 10 => Ok(MetaValue::scalar(type_name, self.unsigned(gguf_width(kind)?)?)),
            1 | 3 | 5 | 11 => Ok(MetaValue::scalar(type_name, self.signed(gguf_width(kind)?)?)),
            6 => Ok(MetaValue::scalar(type_name, self.float(4)?)),
            12 => Ok(MetaValue::scalar(type_name, self.float(8)?)),
            7 => {
                let byte = self.n(1)?;
                if byte > 1 {
                    return Err("GGUF boolean is neither 0 nor 1".into());
                }
                Ok(MetaValue::scalar(type_name, Bool(byte == 1)))
            }
            8 => Ok(MetaValue::scalar(type_name, Str(self.string()?))),
            9 => {
                let inner = self.u32()?;
                let count = self.n(8)?;
                if count > MAX_ITEMS as u64 {
                    return Err(format!("GGUF array count exceeds {MAX_ITEMS}"));
                }
                let element_type = gguf_meta_type(inner)?.to_string();
                let mut items = Vec::new();
                let mut string_terms = Vec::new();
                let mut string_terms_complete = inner == 8;
                let mut numeric_values = Vec::new();
                let mut numeric_complete = true;
                let numeric_kind = matches!(inner, 0 | 1 | 2 | 3 | 4 | 5 | 6 | 10 | 11 | 12);
                for index in 0..count {
                    check_work()?;
                    let child = self.meta_value(inner, depth + 1)?;
                    if index < 8 {
                        items.push(child.value.clone());
                    }
                    if inner == 8 {
                        if let Str(text) = &child.value {
                            if string_terms.len() < MAX_TERMS {
                                string_terms.push(text.clone());
                            } else {
                                string_terms_complete = false;
                            }
                        } else {
                            string_terms_complete = false;
                        }
                    }
                    if numeric_kind {
                        if let Num(_) = &child.value {
                            if numeric_values.len() < MAX_TERMS {
                                numeric_values.push(child.value.clone());
                            } else {
                                numeric_complete = false;
                            }
                        } else {
                            numeric_complete = false;
                        }
                    } else if numeric_values.len().saturating_add(child.numeric_values.len()) <= MAX_TERMS {
                        if !child.numeric_complete {
                            numeric_complete = false;
                        }
                        numeric_values.extend(child.numeric_values.iter().cloned());
                    } else if !child.numeric_values.is_empty() || !child.numeric_complete {
                        numeric_complete = false;
                    }
                }
                if inner == 8 && count > MAX_TERMS as u64 {
                    string_terms_complete = false;
                }
                Ok(MetaValue {
                    type_name: type_name.into(),
                    value: Arr(items),
                    element_type: Some(element_type),
                    element_count: Some(count),
                    preview_complete: count <= 8,
                    string_terms,
                    string_terms_complete,
                    numeric_values,
                    numeric_complete,
                })
            }
            _ => Err(format!("Unknown GGUF metadata value type {kind}")),
        }
    }
    fn unsigned(&mut self, width: usize) -> Result<Json> {
        Ok(Num(self.n(width)?.to_string()))
    }
    fn signed(&mut self, width: usize) -> Result<Json> {
        let raw = self.n(width)?;
        let value = if width >= 8 {
            raw as i64
        } else {
            let shift = 64 - width * 8;
            ((raw << shift) as i64) >> shift
        };
        Ok(Num(value.to_string()))
    }
    fn float(&mut self, width: usize) -> Result<Json> {
        let bytes = self.take(width)?;
        let value = if width == 4 {
            let mut block = [0u8; 4];
            block.copy_from_slice(bytes);
            if self.be { f32::from_be_bytes(block) as f64 } else { f32::from_le_bytes(block) as f64 }
        } else {
            let mut block = [0u8; 8];
            block.copy_from_slice(bytes);
            if self.be { f64::from_be_bytes(block) } else { f64::from_le_bytes(block) }
        };
        if value.is_finite() {
            Ok(Num(format!("{value}")))
        } else {
            Ok(Null)
        }
    }
}

struct MetaValue {
    type_name: String,
    value: Json,
    element_type: Option<String>,
    element_count: Option<u64>,
    preview_complete: bool,
    string_terms: Vec<String>,
    string_terms_complete: bool,
    numeric_values: Vec<Json>,
    numeric_complete: bool,
}

impl MetaValue {
    fn scalar(type_name: &str, value: Json) -> Self {
        Self {
            type_name: type_name.into(),
            numeric_values: match &value {
                Num(text) => vec![Num(text.clone())],
                _ => Vec::new(),
            },
            numeric_complete: true,
            value,
            element_type: None,
            element_count: None,
            preview_complete: true,
            string_terms: Vec::new(),
            string_terms_complete: false,
        }
    }
}

fn gguf_width(kind: u32) -> Result<usize> {
    Ok(match kind {
        0 | 1 | 7 => 1,
        2 | 3 => 2,
        4 | 5 | 6 => 4,
        10 | 11 | 12 => 8,
        _ => return Err(format!("Unknown GGUF metadata value type {kind}")),
    })
}

fn gguf_meta_type(kind: u32) -> Result<&'static str> {
    Ok(match kind {
        0 => "UINT8",
        1 => "INT8",
        2 => "UINT16",
        3 => "INT16",
        4 => "UINT32",
        5 => "INT32",
        6 => "FLOAT32",
        7 => "BOOL",
        8 => "STRING",
        9 => "ARRAY",
        10 => "UINT64",
        11 => "INT64",
        12 => "FLOAT64",
        _ => return Err(format!("Unknown GGUF metadata value type {kind}")),
    })
}

fn gguf_tensor_type(code: u32) -> (&'static str, Option<(u64, u64)>) {
    match code {
        0 => ("F32", Some((1, 4))),
        1 => ("F16", Some((1, 2))),
        2 => ("Q4_0", Some((32, 18))),
        3 => ("Q4_1", Some((32, 20))),
        6 => ("Q5_0", Some((32, 22))),
        7 => ("Q5_1", Some((32, 24))),
        8 => ("Q8_0", Some((32, 34))),
        9 => ("Q8_1", Some((32, 36))),
        10 => ("Q2_K", Some((256, 84))),
        11 => ("Q3_K", Some((256, 110))),
        12 => ("Q4_K", Some((256, 144))),
        13 => ("Q5_K", Some((256, 176))),
        14 => ("Q6_K", Some((256, 210))),
        15 => ("Q8_K", Some((256, 292))),
        16 => ("IQ2_XXS", Some((256, 66))),
        17 => ("IQ2_XS", Some((256, 74))),
        18 => ("IQ3_XXS", Some((256, 98))),
        19 => ("IQ1_S", Some((256, 50))),
        20 => ("IQ4_NL", Some((32, 18))),
        21 => ("IQ3_S", Some((256, 110))),
        22 => ("IQ2_S", Some((256, 82))),
        23 => ("IQ4_XS", Some((256, 136))),
        24 => ("I8", Some((1, 1))),
        25 => ("I16", Some((1, 2))),
        26 => ("I32", Some((1, 4))),
        27 => ("I64", Some((1, 8))),
        28 => ("F64", Some((1, 8))),
        29 => ("IQ1_M", Some((256, 56))),
        30 => ("BF16", Some((1, 2))),
        34 => ("TQ1_0", Some((256, 54))),
        35 => ("TQ2_0", Some((256, 66))),
        39 => ("MXFP4", Some((32, 17))),
        40 => ("NVFP4", Some((64, 36))),
        41 => ("Q1_0", Some((128, 18))),
        42 => ("Q2_0", Some((64, 18))),
        43 => ("F8_E4M3", Some((1, 1))),
        _ => ("unknown", None),
    }
}

fn gguf_nbytes(layout: Option<(u64, u64)>, shape: &[String]) -> Option<u128> {
    let (block, size) = layout?;
    if block == 0 {
        return None;
    }
    if shape.iter().any(|dim| dim == "0") {
        return Some(0);
    }
    if shape.is_empty() {
        return if block == 1 { Some(size as u128) } else { None };
    }
    let row = shape[0].parse::<u128>().ok()?;
    if row % block as u128 != 0 {
        return None;
    }
    let mut total = (row / block as u128).checked_mul(size as u128)?;
    for dim in &shape[1..] {
        let dim = dim.parse::<u128>().ok()?;
        total = total.checked_mul(dim)?;
    }
    Some(total)
}

fn align_up(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 {
        return Err("GGUF alignment is zero".into());
    }
    let rem = value % alignment;
    if rem == 0 {
        Ok(value)
    } else {
        value.checked_add(alignment - rem).ok_or_else(|| "GGUF data start overflow".into())
    }
}

fn parse_gguf(data: &[u8]) -> Result<Model> {
    if data.len() < 12 {
        return Err("Incomplete GGUF header".into());
    }
    let version_bytes: [u8; 4] = data[4..8].try_into().unwrap();
    let le = u32::from_le_bytes(version_bytes);
    let be = u32::from_be_bytes(version_bytes);
    let big = le != 2 && le != 3 && be == 3;
    let version = if big { be } else { le };
    if version != 2 && version != 3 {
        return Err(format!("Unsupported GGUF version encoding {version}; supported encodings are version 2 little-endian and version 3"));
    }
    let mut reader = Gguf { data, at: 8, be: big, work: 0 };
    let tensor_count = reader.n(8)?;
    let metadata_count = reader.n(8)?;
    if tensor_count > MAX_ITEMS as u64 || metadata_count > MAX_ITEMS as u64 {
        return Err(format!("GGUF tensor or metadata count exceeds {MAX_ITEMS}"));
    }
    let mut model = empty_model("gguf");
    model.version = Some(version as u64);
    model.byte_order = if big { "big" } else { "little" };
    let mut alignment = 32u64;
    let mut seen = BTreeMap::<String, ()>::new();
    for _ in 0..metadata_count {
        check_work()?;
        let source = reader.at as u64;
        let key = reader.string()?;
        if key.is_empty() {
            return Err("GGUF metadata key is empty".into());
        }
        if seen.insert(key.clone(), ()).is_some() {
            return Err(format!("Duplicate GGUF metadata key {key}"));
        }
        let kind = reader.u32()?;
        let parsed = reader.meta_value(kind, 0)?;
        if key == "general.alignment" {
            if kind != 4 {
                return Err("GGUF alignment must have UINT32 type".into());
            }
            let Num(raw) = &parsed.value else {
                return Err("GGUF alignment is not an integer".into());
            };
            alignment = raw.parse::<u64>().map_err(|_| "GGUF alignment exceeds 64 bits")?;
            if alignment == 0 || alignment % 8 != 0 || alignment > 1024 * 1024 {
                return Err("GGUF alignment must be a positive multiple of 8 within 1 MiB".into());
            }
        }
        add_meta(&mut model, &key, &parsed.type_name, parsed.value.clone(), source, reader.at as u64 - source)?;
        if parsed.element_count.is_some() && is_threshold_key(&key) {
            let kind = if parsed.element_type.as_deref().unwrap_or("").contains("FLOAT") { "float" } else { "int" };
            if parsed.numeric_values.is_empty() {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("metadata {key} is an array threshold whose values were not decoded"));
            } else {
                if !parsed.numeric_complete {
                    model.threshold_coverage = "partial";
                    let shown = parsed.element_count.unwrap_or(parsed.numeric_values.len() as u64);
                    model.limitations.push(format!("metadata {key} retained {} of {shown} numeric values", parsed.numeric_values.len()));
                }
                note_number_list(&mut model, &format!("metadata:{key}"), &key, &parsed.numeric_values, kind)?;
            }
        } else {
            note_numeric_meta(&mut model, &key, &parsed.value)?;
        }
        note_label_terms(&mut model, &key, &parsed)?;
        let meta = model.metadata.last_mut().unwrap();
        meta.element_type = parsed.element_type;
        meta.element_count = parsed.element_count;
        meta.preview_complete = parsed.preview_complete;
    }
    model.alignment = Some(alignment);
    let mut names = BTreeMap::<String, ()>::new();
    let mut records = Vec::new();
    for _ in 0..tensor_count {
        check_work()?;
        let source = reader.at as u64;
        let name = reader.string()?;
        if name.is_empty() {
            return Err("GGUF tensor name is empty".into());
        }
        if names.insert(name.clone(), ()).is_some() {
            return Err(format!("Duplicate GGUF tensor name {name}"));
        }
        let rank = reader.u32()?;
        if rank > 32 {
            return Err(format!("GGUF tensor rank {rank} exceeds 32"));
        }
        let mut shape = Vec::new();
        for _ in 0..rank {
            push_item(&mut shape, reader.n(8)?.to_string(), "shape dimensions")?;
        }
        let type_code = reader.u32()?;
        let offset = reader.n(8)?;
        if offset % alignment != 0 {
            return Err("GGUF tensor offset is not aligned".into());
        }
        records.push((name, shape, type_code, offset, source, reader.at as u64 - source));
    }
    let table_end = reader.at as u64;
    let data_start = align_up(table_end, alignment)?;
    if data_start > data.len() as u64 {
        return Err("GGUF aligned data start exceeds the file".into());
    }
    model.tensor_data_offset = Some(data_start);
    let mut spans = Vec::new();
    for (name, shape, type_code, offset, source, source_length) in records {
        let begin = data_start.checked_add(offset).ok_or("GGUF absolute offset overflow")?;
        if begin > data.len() as u64 {
            return Err("GGUF tensor offset exceeds the file".into());
        }
        let (type_name, layout) = gguf_tensor_type(type_code);
        let mut elements = 1u128;
        if shape.iter().any(|dim| dim == "0") {
            elements = 0;
        } else {
            for dim in &shape {
                let dim = dim.parse::<u128>().map_err(|_| "GGUF dimension is not an integer")?;
                elements = elements.checked_mul(dim).ok_or("GGUF shape product overflow")?;
            }
        }
        let mut tensor = blank_tensor(0, name.clone(), source);
        tensor.graph_index = model.tensors.len();
        tensor.type_name = type_name.into();
        tensor.type_id = Some(type_code as i64);
        tensor.shape = Some(shape.clone());
        tensor.elements = Some(elements);
        tensor.is_initializer = true;
        tensor.source_length = source_length;
        tensor.file_offset = Some(begin);
        tensor.data_offset = Some(begin);
        if let Some(bytes) = gguf_nbytes(layout, &shape) {
            let len = u64::try_from(bytes).map_err(|_| "GGUF tensor extent overflow")?;
            let end = begin.checked_add(len).ok_or("GGUF tensor extent overflow")?;
            if end > data.len() as u64 {
                return Err("GGUF tensor extent exceeds the file".into());
            }
            tensor.byte_length = Some(len);
            tensor.byte_length_state = "declared";
            tensor.storage_validation = "consistent";
            if len > 0 {
                let start = usize::try_from(begin).map_err(|_| "GGUF offset is not addressable")?;
                let stop = usize::try_from(end).map_err(|_| "GGUF offset is not addressable")?;
                model.payloads.push((start, stop));
                spans.push((begin, end));
            }
        } else {
            tensor.byte_length = None;
            tensor.byte_length_state = "unknown";
            tensor.storage_validation = "unknown";
            model.limitations.push(format!("GGUF tensor {name} uses an encoded layout whose byte length was not derived"));
        }
        push_item(&mut model.tensors, tensor, "tensors")?;
    }
    spans.sort_unstable();
    for pair in spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err("Known GGUF tensor extents overlap".into());
        }
    }
    declare_graph(&mut model, "gguf")?;
    Ok(model)
}

struct HeaderParser<'a> {
    data: &'a [u8],
    i: usize,
    depth: u32,
}

impl<'a> HeaderParser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.data.get(self.i), Some(byte) if byte.is_ascii_whitespace()) {
            self.i += 1;
        }
    }
    fn bump(&mut self) -> Result<u8> {
        let byte = *self.data.get(self.i).ok_or("safetensors header ended early")?;
        self.i += 1;
        Ok(byte)
    }
    fn value(&mut self) -> Result<Json> {
        self.skip_ws();
        let byte = *self.data.get(self.i).ok_or("safetensors header ended early")?;
        match byte {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Str(self.string()?)),
            b't' => self.literal(b"true", Bool(true)),
            b'f' => self.literal(b"false", Bool(false)),
            b'n' => self.literal(b"null", Null),
            b'0'..=b'9' => self.number(),
            b'-' => Err("safetensors header number must be an unsigned integer".into()),
            _ => Err("safetensors header has an unexpected byte".into()),
        }
    }
    fn literal(&mut self, text: &[u8], value: Json) -> Result<Json> {
        let end = self.i.checked_add(text.len()).ok_or("safetensors header ended early")?;
        if self.data.get(self.i..end) != Some(text) {
            return Err("safetensors header literal is incomplete".into());
        }
        self.i = end;
        Ok(value)
    }
    fn number(&mut self) -> Result<Json> {
        let start = self.i;
        if self.data.get(self.i) == Some(&b'0') {
            self.i += 1;
            if matches!(self.data.get(self.i), Some(b'0'..=b'9')) {
                return Err("safetensors header number has a leading zero".into());
            }
        } else {
            if !matches!(self.data.get(self.i), Some(b'1'..=b'9')) {
                return Err("safetensors header number is invalid".into());
            }
            while matches!(self.data.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.data.get(self.i), Some(b'.' | b'e' | b'E' | b'+' | b'-')) {
            return Err("safetensors header number must be an unsigned integer".into());
        }
        let raw = std::str::from_utf8(&self.data[start..self.i]).map_err(|_| "safetensors header number is invalid")?;
        if raw.parse::<u64>().is_err() {
            return Err("safetensors header number exceeds 64 bits".into());
        }
        Ok(Num(raw.to_string()))
    }
    fn string(&mut self) -> Result<String> {
        if self.bump()? != b'"' {
            return Err("safetensors string is missing its opening quote".into());
        }
        let mut out = String::new();
        loop {
            if out.len() > MAX_NAME {
                return Err(format!("safetensors string exceeds {MAX_NAME}"));
            }
            let byte = self.bump()?;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    match self.bump()? {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err("safetensors string has an unknown escape".into()),
                    }
                }
                byte if byte < 0x20 => return Err("safetensors string contains a raw control byte".into()),
                byte if byte < 0x80 => out.push(byte as char),
                byte => self.push_utf8(byte, &mut out)?,
            }
        }
    }
    fn push_utf8(&mut self, first: u8, out: &mut String) -> Result<()> {
        let width = if first & 0xe0 == 0xc0 {
            2
        } else if first & 0xf0 == 0xe0 {
            3
        } else if first & 0xf8 == 0xf0 {
            4
        } else {
            return Err("safetensors string is not UTF-8".into());
        };
        let mut buf = [0u8; 4];
        buf[0] = first;
        for index in 1..width {
            buf[index] = self.bump()?;
        }
        let text = std::str::from_utf8(&buf[..width]).map_err(|_| "safetensors string is not UTF-8")?;
        out.push_str(text);
        Ok(())
    }
    fn hex4(&mut self) -> Result<u32> {
        let mut code = 0u32;
        for _ in 0..4 {
            let byte = self.bump()?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err("safetensors string escape is not hexadecimal".into()),
            };
            code = (code << 4) | u32::from(digit);
        }
        Ok(code)
    }
    fn unicode_escape(&mut self) -> Result<char> {
        let code = self.hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bump()? != b'\\' || self.bump()? != b'u' {
                return Err("safetensors string surrogate pair is incomplete".into());
            }
            let low = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err("safetensors string surrogate pair is incomplete".into());
            }
            let point = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
            return char::from_u32(point).ok_or_else(|| "safetensors string escape is not a scalar value".into());
        }
        if (0xDC00..=0xDFFF).contains(&code) {
            return Err("safetensors string surrogate pair is incomplete".into());
        }
        char::from_u32(code).ok_or_else(|| "safetensors string escape is not a scalar value".into())
    }
    fn object(&mut self) -> Result<Json> {
        if self.depth >= 8 {
            return Err("safetensors header nesting exceeds 8".into());
        }
        self.depth += 1;
        if self.bump()? != b'{' {
            return Err("safetensors header object is invalid".into());
        }
        let mut map = BTreeMap::new();
        loop {
            check_work()?;
            self.skip_ws();
            let byte = *self.data.get(self.i).ok_or("safetensors header object ended early")?;
            if byte == b'}' {
                self.i += 1;
                self.depth -= 1;
                return Ok(Obj(map.into()));
            }
            if !map.is_empty() {
                if byte != b',' {
                    return Err("safetensors header object is missing a comma".into());
                }
                self.i += 1;
                self.skip_ws();
            }
            let key = self.string()?;
            if map.contains_key(&key) {
                return Err(format!("safetensors header repeats key {key}"));
            }
            self.skip_ws();
            if self.bump()? != b':' {
                return Err("safetensors header object is missing a colon".into());
            }
            if map.len() >= MAX_ITEMS {
                return Err(format!("safetensors header object exceeds {MAX_ITEMS}"));
            }
            map.insert(key, self.value()?);
        }
    }
    fn array(&mut self) -> Result<Json> {
        if self.depth >= 8 {
            return Err("safetensors header nesting exceeds 8".into());
        }
        self.depth += 1;
        if self.bump()? != b'[' {
            return Err("safetensors header array is invalid".into());
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            let byte = *self.data.get(self.i).ok_or("safetensors header array ended early")?;
            if byte == b']' {
                self.i += 1;
                self.depth -= 1;
                return Ok(Arr(items));
            }
            if !items.is_empty() {
                if byte != b',' {
                    return Err("safetensors header array is missing a comma".into());
                }
                self.i += 1;
            }
            check_work()?;
            if items.len() >= MAX_ITEMS {
                return Err(format!("safetensors header array exceeds {MAX_ITEMS}"));
            }
            items.push(self.value()?);
        }
    }
}

fn parse_header_json(bytes: &[u8]) -> Result<Json> {
    let mut parser = HeaderParser { data: bytes, i: 0, depth: 0 };
    let value = parser.value()?;
    parser.skip_ws();
    if parser.i != parser.data.len() {
        return Err("safetensors header has trailing bytes".into());
    }
    Ok(value)
}

fn json_u64(value: &Json, what: &str) -> Result<u64> {
    let Num(raw) = value else {
        return Err(format!("safetensors {what} must be an unsigned integer"));
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("safetensors {what} must be an unsigned integer"));
    }
    raw.parse::<u64>().map_err(|_| format!("safetensors {what} exceeds 64 bits"))
}

fn safetensor_bits(dtype: &str) -> Option<u64> {
    Some(match dtype {
        "F4" => 4,
        "F6_E2M3" | "F6_E3M2" => 6,
        "BOOL" | "U8" | "I8" | "F8_E5M2" | "F8_E4M3" | "F8_E8M0" | "F8_E4M3FNUZ" | "F8_E5M2FNUZ" => 8,
        "I16" | "U16" | "F16" | "BF16" => 16,
        "I32" | "U32" | "F32" => 32,
        "I64" | "U64" | "F64" | "C64" => 64,
        _ => return None,
    })
}

fn parse_safetensors(data: &[u8]) -> Result<Model> {
    if data.len() < 8 {
        return Err("safetensors header length is incomplete".into());
    }
    let header_len = u64::from_le_bytes(data[..8].try_into().unwrap());
    if header_len == 0 {
        return Err("safetensors header is empty".into());
    }
    if header_len > 32 * 1024 * 1024 {
        return Err(format!("safetensors header length {header_len} exceeds the 32 MiB bound"));
    }
    let data_start = 8u64.checked_add(header_len).ok_or("safetensors header offset overflow")?;
    if data_start > data.len() as u64 {
        return Err("safetensors header extends beyond the file".into());
    }
    let header_bytes = &data[8..data_start as usize];
    if header_bytes.first() != Some(&b'{') {
        return Err("safetensors header must be an object".into());
    }
    let Obj(fields) = parse_header_json(header_bytes)? else {
        return Err("safetensors header must be an object".into());
    };
    if fields.len() > MAX_ITEMS + 1 {
        return Err(format!("safetensors member count exceeds {MAX_ITEMS}"));
    }
    let mut model = empty_model("safetensors");
    model.tensor_data_offset = Some(data_start);
    let mut intervals = Vec::new();
    for (name, value) in &fields {
        check_work()?;
        if name == "__metadata__" {
            let Obj(meta) = value else {
                return Err("safetensors metadata must be an object".into());
            };
            for (key, item) in meta {
                check_work()?;
                let Str(text) = item else {
                    return Err("safetensors metadata values must be strings".into());
                };
                let source = 8u64;
                add_meta(&mut model, key, "STRING", s(text), source, text.len() as u64)?;
                note_numeric_meta(&mut model, key, item)?;
            }
            continue;
        }
        let Obj(descriptor) = value else {
            return Err("safetensors tensor descriptor must be an object".into());
        };
        let dtype = match descriptor.get("dtype") {
            Some(Str(text)) => text.as_str(),
            Some(_) => return Err("safetensors dtype must be text".into()),
            None => return Err("safetensors tensor descriptor is missing dtype".into()),
        };
        let shape = match descriptor.get("shape") {
            Some(Arr(items)) => items,
            Some(_) => return Err("safetensors shape must be an array".into()),
            None => return Err("safetensors tensor descriptor is missing shape".into()),
        };
        if shape.len() > 32 {
            return Err("safetensors tensor rank exceeds 32".into());
        }
        let mut dims = Vec::new();
        for item in shape {
            push_item(&mut dims, json_u64(item, "shape dimension")?, "shape dimensions")?;
        }
        let offsets = match descriptor.get("data_offsets") {
            Some(Arr(items)) if items.len() == 2 => items,
            Some(Arr(_)) => return Err("safetensors data_offsets require two integers".into()),
            Some(_) => return Err("safetensors data_offsets must be an array".into()),
            None => return Err("safetensors tensor descriptor is missing data_offsets".into()),
        };
        let begin = json_u64(&offsets[0], "data offset")?;
        let end = json_u64(&offsets[1], "data offset")?;
        if end < begin {
            return Err("safetensors tensor offsets are inverted".into());
        }
        let declared = end - begin;
        let absolute_end = data_start.checked_add(end).ok_or("safetensors tensor offset overflow")?;
        if absolute_end > data.len() as u64 {
            return Err("safetensors tensor extent exceeds the file".into());
        }
        let mut elements = 1u128;
        if dims.iter().any(|dim| *dim == 0) {
            elements = 0;
        } else {
            for dim in &dims {
                elements = elements.checked_mul(*dim as u128).ok_or("safetensors shape product overflow")?;
            }
        }
        let mut tensor = blank_tensor(0, name.clone(), 8);
        tensor.graph_index = model.tensors.len();
        tensor.type_name = dtype.into();
        tensor.shape = Some(dims.iter().map(|dim| dim.to_string()).collect());
        tensor.elements = Some(elements);
        tensor.is_initializer = true;
        tensor.file_offset = Some(data_start + begin);
        tensor.data_offset = Some(data_start + begin);
        if let Some(bits) = safetensor_bits(dtype) {
            let storage_bits = elements.checked_mul(bits as u128).ok_or("safetensors tensor extent overflow")?;
            if storage_bits % 8 != 0 {
                return Err("safetensors tensor packed extent does not end at a whole-byte boundary".into());
            }
            let expected = storage_bits / 8;
            tensor.byte_length = Some(declared);
            tensor.byte_length_state = "declared";
            if expected == declared as u128 {
                tensor.storage_validation = "consistent";
            } else {
                tensor.storage_validation = "unknown";
                model.limitations.push(format!("safetensors tensor {name} extent does not match dtype and shape"));
            }
        } else {
            tensor.byte_length = None;
            tensor.byte_length_state = "unknown";
            tensor.storage_validation = "unknown";
            model.limitations.push(format!("safetensors tensor {name} uses dtype {dtype}, whose byte length was not derived"));
        }
        let start = usize::try_from(data_start + begin).map_err(|_| "safetensors offset is not addressable")?;
        let stop = usize::try_from(absolute_end).map_err(|_| "safetensors offset is not addressable")?;
        model.payloads.push((start, stop));
        intervals.push((begin, end));
        push_item(&mut model.tensors, tensor, "tensors")?;
    }
    intervals.sort_unstable();
    let mut cursor = 0u64;
    let mut contiguous = true;
    for (begin, end) in &intervals {
        if *begin != cursor {
            contiguous = false;
            break;
        }
        cursor = *end;
    }
    if cursor != data.len() as u64 - data_start {
        contiguous = false;
    }
    if !contiguous {
        model.range_partial = true;
        model.limitations.push("safetensors tensor ranges are not a single contiguous span of the data section.".into());
    }
    declare_graph(&mut model, "safetensors")?;
    Ok(model)
}

struct Model {
    format: &'static str,
    version: Option<u64>,
    graphs: Vec<Graph>,
    ops: Vec<Op>,
    tensors: Vec<Tensor>,
    metadata: Vec<Meta>,
    metadata_keys: BTreeSet<String>,
    keywords: Vec<Words>,
    thresholds: Vec<Thresh>,
    limitations: Vec<String>,
    payloads: Vec<(usize, usize)>,
    keyword_coverage: &'static str,
    threshold_coverage: &'static str,
    ops_coverage: &'static str,
    external_payload: bool,
    range_partial: bool,
    byte_order: &'static str,
    alignment: Option<u64>,
    tensor_data_offset: Option<u64>,
}

struct Graph {
    name: String,
    inputs: Vec<Json>,
    outputs: Vec<Json>,
    ops: usize,
    tensors: usize,
}

struct Op {
    graph: usize,
    op: String,
    opcode_index: Option<u64>,
    custom_code: Option<String>,
    inputs: Vec<Json>,
    outputs: Vec<Json>,
    source_offset: u64,
    source_length: u64,
}

struct Tensor {
    graph: usize,
    graph_index: usize,
    name: String,
    type_name: String,
    type_id: Option<i64>,
    shape: Option<Vec<String>>,
    data_offset: Option<u64>,
    file_offset: Option<u64>,
    byte_length: Option<u64>,
    elements: Option<u128>,
    byte_length_state: &'static str,
    storage_validation: &'static str,
    source_offset: u64,
    source_length: u64,
    is_input: bool,
    is_output: bool,
    is_initializer: bool,
    is_value: bool,
    quantization: Option<Quant>,
    buffer_index: Option<usize>,
    values_external: bool,
    external_detail: Option<String>,
}

struct Quant {
    min: Vec<f32>,
    max: Vec<f32>,
    scale: Vec<f32>,
    zero_point: Vec<i64>,
    scale_count: usize,
    zero_count: usize,
    quantized_dimension: Option<i32>,
    complete: bool,
}

struct Meta {
    key: String,
    type_name: String,
    value: Json,
    element_type: Option<String>,
    element_count: Option<u64>,
    preview_complete: bool,
    source_offset: u64,
    source_length: u64,
}

struct Words {
    source: String,
    terms: Vec<String>,
    preview_complete: bool,
}

struct Thresh {
    source: String,
    name: String,
    value: Json,
    kind: &'static str,
}

fn empty_model(format: &'static str) -> Model {
    Model {
        format,
        version: None,
        graphs: Vec::new(),
        ops: Vec::new(),
        tensors: Vec::new(),
        metadata: Vec::new(),
        metadata_keys: BTreeSet::new(),
        keywords: Vec::new(),
        thresholds: Vec::new(),
        limitations: Vec::new(),
        payloads: Vec::new(),
        keyword_coverage: "complete",
        threshold_coverage: "complete",
        ops_coverage: "complete",
        external_payload: false,
        range_partial: false,
        byte_order: "little",
        alignment: None,
        tensor_data_offset: None,
    }
}

fn push_item<T>(items: &mut Vec<T>, item: T, what: &str) -> Result<()> {
    if items.len() >= MAX_ITEMS {
        return Err(format!("{what} exceeds {MAX_ITEMS}"));
    }
    items.push(item);
    Ok(())
}

fn elements_of(shape: &Option<Vec<String>>) -> Option<u128> {
    let dims = shape.as_ref()?;
    let mut total = 1u128;
    for dim in dims {
        if dim.is_empty() || !dim.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if dim.len() > 1 && dim.starts_with('0') {
            return None;
        }
        total = total.checked_mul(dim.parse::<u128>().ok()?)?;
    }
    Some(total)
}

fn decimal(value: u128) -> String {
    value.to_string()
}

fn json_float(value: f64) -> Result<Json> {
    if !value.is_finite() {
        return Err("non-finite numeric value".into());
    }
    Ok(Num(format!("{value}")))
}

fn role_name(tensor: &Tensor) -> &'static str {
    match (tensor.is_input, tensor.is_initializer, tensor.is_output, tensor.is_value) {
        (true, true, _, _) => "stored-input",
        (true, _, _, _) => "input",
        (_, _, true, _) => "output",
        (_, true, _, _) => "initializer",
        (_, _, _, true) => "value",
        _ => "node",
    }
}

fn artifact_json(path: &str, file_size: u64, bytes_read: u64, header_sha: &str, header_len: u64, full_sha: Option<String>, scope: &str) -> Json {
    obj(vec![
        ("path", s(path)),
        ("file_size", Num(file_size.to_string())),
        ("header_sha256", s(header_sha)),
        ("header_length", Num(header_len.to_string())),
        ("sha256", full_sha.map(|value| s(&value)).unwrap_or(Null)),
        ("bytes_read", Num(bytes_read.to_string())),
        ("read_scope", s(scope)),
    ])
}

fn shape_json(shape: &Option<Vec<String>>) -> Json {
    match shape {
        None => Null,
        Some(dims) => Arr(dims.iter().map(|dim| Str(dim.clone())).collect()),
    }
}

fn opt_decimal(value: Option<u128>) -> Json {
    value.map(|item| Str(decimal(item))).unwrap_or(Null)
}

fn opt_u64(value: Option<u64>) -> Json {
    value.map(|item| Num(item.to_string())).unwrap_or(Null)
}

fn render_tensor(index: usize, tensor: &Tensor) -> Json {
    let mut fields = vec![
        ("index", Num(index.to_string())),
        ("graph", Num(tensor.graph.to_string())),
        ("graph_index", Num(tensor.graph_index.to_string())),
        ("name", s(&tensor.name)),
        ("role", s(role_name(tensor))),
        ("type", s(&tensor.type_name)),
        ("type_id", tensor.type_id.map(|id| Num(id.to_string())).unwrap_or(Null)),
        ("shape", shape_json(&tensor.shape)),
        ("data_offset", opt_u64(tensor.data_offset)),
        ("file_offset", opt_u64(tensor.file_offset)),
        ("byte_length", opt_u64(tensor.byte_length)),
        ("parameter_count", opt_decimal(tensor.elements)),
        ("byte_length_state", s(tensor.byte_length_state)),
        ("storage_validation", s(tensor.storage_validation)),
        ("source_offset", Num(tensor.source_offset.to_string())),
        ("source_length", Num(tensor.source_length.to_string())),
        ("json_pointer", Null),
        ("quantization", render_quant(tensor.quantization.as_ref())),
    ];
    let _ = &mut fields;
    obj(fields)
}

fn finite_f32(value: f32) -> Json {
    if value.is_finite() {
        Num(format!("{value}"))
    } else {
        Null
    }
}

fn axis_bound(values: &[f32]) -> Json {
    match values {
        [] => Null,
        [value] => finite_f32(*value),
        many => Arr(many.iter().copied().map(finite_f32).collect()),
    }
}

fn render_quant(quant: Option<&Quant>) -> Json {
    let Some(quant) = quant else { return Null };
    let non_finite = quant.min.iter().chain(quant.max.iter()).chain(quant.scale.iter()).any(|value| !value.is_finite());
    let mut fields = vec![
        ("min", axis_bound(&quant.min)),
        ("max", axis_bound(&quant.max)),
        ("scale", Arr(quant.scale.iter().copied().map(finite_f32).collect())),
        ("zero_point", Arr(quant.zero_point.iter().map(|value| Num(value.to_string())).collect())),
        ("scale_count", Num(quant.scale_count.to_string())),
        ("zero_point_count", Num(quant.zero_count.to_string())),
        ("preview_complete", Bool(quant.complete && !non_finite)),
    ];
    if let Some(dimension) = quant.quantized_dimension {
        fields.push(("quantized_dimension", Num(dimension.to_string())));
    }
    obj(fields)
}

fn render_op(index: usize, op: &Op) -> Json {
    obj(vec![
        ("index", Num(index.to_string())),
        ("graph", Num(op.graph.to_string())),
        ("op", s(&op.op)),
        ("opcode_index", opt_u64(op.opcode_index)),
        ("custom_code", op.custom_code.as_ref().map(|value| s(value)).unwrap_or(Null)),
        ("inputs", Arr(op.inputs.clone())),
        ("outputs", Arr(op.outputs.clone())),
        ("source_offset", Num(op.source_offset.to_string())),
        ("source_length", Num(op.source_length.to_string())),
    ])
}

fn render_meta(index: usize, meta: &Meta) -> Json {
    obj(vec![
        ("index", Num(index.to_string())),
        ("key", s(&meta.key)),
        ("type", s(&meta.type_name)),
        ("value", meta.value.clone()),
        ("element_type", meta.element_type.as_ref().map(|value| s(value)).unwrap_or(Null)),
        ("element_count", meta.element_count.map(|value| Num(value.to_string())).unwrap_or(Null)),
        ("preview_complete", Bool(meta.preview_complete)),
        ("source_offset", Num(meta.source_offset.to_string())),
        ("source_length", Num(meta.source_length.to_string())),
        ("json_pointer", Null),
    ])
}

fn render_words(index: usize, words: &Words) -> Json {
    obj(vec![
        ("index", Num(index.to_string())),
        ("source", s(&words.source)),
        ("terms", Arr(words.terms.iter().map(|term| s(term)).collect())),
        ("term_count", Num(words.terms.len().to_string())),
        ("preview_complete", Bool(words.preview_complete)),
    ])
}

fn render_threshold(index: usize, threshold: &Thresh) -> Json {
    obj(vec![
        ("index", Num(index.to_string())),
        ("source", s(&threshold.source)),
        ("name", s(&threshold.name)),
        ("value", threshold.value.clone()),
        ("kind", s(threshold.kind)),
    ])
}

fn render_graph(index: usize, graph: &Graph) -> Json {
    obj(vec![
        ("index", Num(index.to_string())),
        ("name", s(&graph.name)),
        ("inputs", Arr(graph.inputs.clone())),
        ("outputs", Arr(graph.outputs.clone())),
        ("ops", Num(graph.ops.to_string())),
        ("tensors", Num(graph.tensors.to_string())),
    ])
}

struct TypeRow {
    type_name: String,
    tensors: u64,
    parameter_count: Option<u128>,
    bytes: Option<u64>,
    saw_length: bool,
}

fn type_rows(model: &Model) -> Vec<TypeRow> {
    let mut rows: BTreeMap<String, TypeRow> = BTreeMap::new();
    for tensor in &model.tensors {
        let row = rows.entry(tensor.type_name.clone()).or_insert_with(|| TypeRow {
            type_name: tensor.type_name.clone(),
            tensors: 0,
            parameter_count: Some(0),
            bytes: Some(0),
            saw_length: false,
        });
        row.tensors += 1;
        match (row.parameter_count, tensor.elements) {
            (Some(total), Some(extra)) => row.parameter_count = total.checked_add(extra),
            _ => row.parameter_count = None,
        }
        if tensor.byte_length_state == "unknown" {
            continue;
        }
        row.saw_length = true;
        match (row.bytes, tensor.byte_length) {
            (Some(total), Some(extra)) => row.bytes = total.checked_add(extra),
            _ => row.bytes = None,
        }
    }
    rows.into_values().map(|mut row| {
        if !row.saw_length {
            row.bytes = None;
        }
        row
    }).collect()
}

fn parameter_total(model: &Model) -> Option<u128> {
    let mut total = 0u128;
    for tensor in &model.tensors {
        total = total.checked_add(tensor.elements?)?;
    }
    Some(total)
}

fn stored_parameter_total(model: &Model) -> Option<u128> {
    let stored: Vec<&Tensor> = model.tensors.iter().filter(|tensor| tensor.byte_length.is_some() || tensor.is_initializer).collect();
    if stored.is_empty() {
        return None;
    }
    let mut total = 0u128;
    for tensor in stored {
        total = total.checked_add(tensor.elements?)?;
    }
    Some(total)
}

fn tensor_bytes(model: &Model) -> Option<u64> {
    let mut total = 0u64;
    let mut any = false;
    for tensor in &model.tensors {
        if tensor.byte_length_state == "unknown" {
            continue;
        }
        any = true;
        total = total.checked_add(tensor.byte_length?)?;
    }
    if any { Some(total) } else { None }
}

fn storage_coverage(model: &Model) -> &'static str {
    let declared: Vec<&Tensor> = model.tensors.iter().filter(|tensor| tensor.byte_length.is_some()).collect();
    let consistent = declared.iter().filter(|tensor| tensor.storage_validation == "consistent").count();
    if model.external_payload {
        return if consistent > 0 { "partial" } else { "unknown" };
    }
    if declared.is_empty() {
        return "unknown";
    }
    let unknown_initializer = model.tensors.iter().any(|tensor| tensor.is_initializer && tensor.byte_length.is_none());
    if consistent == declared.len() && !unknown_initializer {
        "complete"
    } else if consistent == 0 {
        "unknown"
    } else {
        "partial"
    }
}

fn range_coverage(model: &Model) -> &'static str {
    if model.external_payload || model.range_partial {
        return "partial";
    }
    let known = model.tensors.iter().any(|tensor| tensor.byte_length.is_some());
    let initializer_unknown = model.tensors.iter().any(|tensor| tensor.is_initializer && tensor.byte_length.is_none());
    if known && initializer_unknown {
        "partial"
    } else if known {
        "complete"
    } else {
        "unknown"
    }
}

fn counts_json(model: &Model, types: usize) -> Json {
    obj(vec![
        ("metadata", Num(model.metadata.len().to_string())),
        ("tensors", Num(model.tensors.len().to_string())),
        ("types", Num(types.to_string())),
        ("ops", Num(model.ops.len().to_string())),
        ("graphs", Num(model.graphs.len().to_string())),
        ("keyword_lists", Num(model.keywords.len().to_string())),
        ("thresholds", Num(model.thresholds.len().to_string())),
    ])
}

fn totals_json(model: &Model) -> Json {
    obj(vec![
        ("confidence", s("derived")),
        ("parameter_count", opt_decimal(parameter_total(model))),
        ("stored_parameter_count", opt_decimal(stored_parameter_total(model))),
        ("tensor_bytes", opt_u64(tensor_bytes(model))),
    ])
}

fn coverage_json(model: &Model) -> Json {
    obj(vec![
        ("header", s("complete")),
        ("tensor_data", s("not-interpreted")),
        ("ops", s(model.ops_coverage)),
        ("keyword_lists", s(model.keyword_coverage)),
        ("thresholds", s(model.threshold_coverage)),
        ("array_values", s(model.keyword_coverage)),
        ("tensor_ranges", s(range_coverage(model))),
        ("storage_sizes", s(storage_coverage(model))),
    ])
}

fn identity_json(model: &Model, artifact: &Json) -> Vec<(&'static str, Json)> {
    vec![
        ("artifact", artifact.clone()),
        ("format", s(model.format)),
        ("version", model.version.map(|value| Num(value.to_string())).unwrap_or(Null)),
        ("byte_order", s(model.byte_order)),
        ("alignment", model.alignment.map(|value| Num(value.to_string())).unwrap_or(Null)),
        ("tensor_data_offset", model.tensor_data_offset.map(|value| Num(value.to_string())).unwrap_or(Null)),
    ]
}

fn render_summary(model: &Model, artifact: &Json) -> Json {
    let types = type_rows(model);
    let mut fields = identity_json(model, artifact);
    fields.push(("totals", totals_json(model)));
    fields.push(("counts", counts_json(model, types.len())));
    fields.push(("headlines", headlines(model)));
    fields.push(("graphs", Arr(model.graphs.iter().enumerate().map(|(index, graph)| render_graph(index, graph)).collect())));
    fields.push(("keyword_lists", Arr(model.keywords.iter().enumerate().map(|(index, words)| render_words(index, words)).collect())));
    fields.push(("thresholds", Arr(model.thresholds.iter().enumerate().map(|(index, item)| render_threshold(index, item)).collect())));
    fields.push(("coverage", coverage_json(model)));
    fields.push(("limitations", Arr(model.limitations.iter().map(|item| s(item)).collect())));
    obj(fields)
}

fn render_complete(model: &Model, artifact: &Json) -> Json {
    let types = type_rows(model);
    let mut fields = identity_json(model, artifact);
    fields.push(("graphs", Arr(model.graphs.iter().enumerate().map(|(index, graph)| render_graph(index, graph)).collect())));
    fields.push(("ops", Arr(model.ops.iter().enumerate().map(|(index, op)| render_op(index, op)).collect())));
    fields.push(("tensors", Arr(model.tensors.iter().enumerate().map(|(index, tensor)| render_tensor(index, tensor)).collect())));
    fields.push(("metadata", Arr(model.metadata.iter().enumerate().map(|(index, meta)| render_meta(index, meta)).collect())));
    fields.push(("keyword_lists", Arr(model.keywords.iter().enumerate().map(|(index, words)| render_words(index, words)).collect())));
    fields.push(("thresholds", Arr(model.thresholds.iter().enumerate().map(|(index, item)| render_threshold(index, item)).collect())));
    fields.push(("totals", {
        let mut totals = totals_json(model);
        if let Obj(map) = &mut totals {
            map.insert(
                "by_type".into(),
                Arr(types.iter().enumerate().map(|(index, row)| render_type(index, row)).collect()),
            );
        }
        totals
    }));
    fields.push(("counts", counts_json(model, types.len())));
    fields.push(("coverage", coverage_json(model)));
    fields.push(("limitations", Arr(model.limitations.iter().map(|item| s(item)).collect())));
    obj(fields)
}

fn render_type(index: usize, row: &TypeRow) -> Json {
    obj(vec![
        ("index", Num(index.to_string())),
        ("type", s(&row.type_name)),
        ("tensors", Num(row.tensors.to_string())),
        ("parameter_count", opt_decimal(row.parameter_count)),
        ("bytes", opt_u64(row.bytes)),
    ])
}

fn headlines(model: &Model) -> Json {
    let mut rows = Vec::new();
    for (index, meta) in model.metadata.iter().enumerate() {
        if meta.element_count.is_some() || meta.key.len() > 512 || meta.type_name.len() > 512 {
            continue;
        }
        let keep = match &meta.value {
            Null | Bool(_) | Num(_) => true,
            Str(value) => value.len() <= 512,
            _ => false,
        };
        if !keep {
            continue;
        }
        rows.push(obj(vec![
            ("index", Num(index.to_string())),
            ("key", s(&meta.key)),
            ("type", s(&meta.type_name)),
            ("value", meta.value.clone()),
            ("element_type", Null),
            ("element_count", Null),
            ("preview_complete", Bool(meta.preview_complete)),
        ]));
        if rows.len() == 16 {
            break;
        }
    }
    Arr(rows)
}

struct ViewReq {
    collection: String,
    offset: usize,
    limit: usize,
    indices: Option<Vec<usize>>,
    names: Option<Vec<String>>,
    types: Option<Vec<String>>,
    keys: Option<Vec<String>>,
    storage: Option<Vec<String>>,
    fields: Option<Vec<String>>,
}

fn parse_view(value: &Json) -> Result<ViewReq> {
    let Obj(map) = value else {
        return Err("view must be an object".into());
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "collection" | "offset" | "limit" | "indices" | "names" | "types" | "keys" | "storage_validation" | "fields"
        ) {
            return Err(format!("unexpected view field {key}"));
        }
    }
    let collection = match map.get("collection") {
        Some(Str(value)) => value.clone(),
        Some(_) => return Err("view.collection must be text".into()),
        None => return Err("view.collection is required".into()),
    };
    if !matches!(
        collection.as_str(),
        "tensors" | "metadata" | "types" | "ops" | "keyword_lists" | "thresholds" | "graphs"
    ) {
        return Err("view.collection must be tensors, metadata, types, ops, keyword_lists, thresholds, or graphs".into());
    }
    let offset = match map.get("offset") {
        None => 0,
        Some(value) => expect_usize(value, "view.offset")?,
    };
    let limit = match map.get("limit") {
        None => 32,
        Some(value) => {
            let limit = expect_usize(value, "view.limit")?;
            if limit == 0 {
                return Err("view.limit must be a positive integer".into());
            }
            limit
        }
    };
    Ok(ViewReq {
        collection,
        offset,
        limit,
        indices: optional_usize_list(map, "indices")?,
        names: optional_string_list(map, "names")?,
        types: optional_string_list(map, "types")?,
        keys: optional_string_list(map, "keys")?,
        storage: optional_string_list(map, "storage_validation")?,
        fields: optional_string_list(map, "fields")?,
    })
}

fn expect_usize(value: &Json, name: &str) -> Result<usize> {
    let Num(raw) = value else {
        return Err(format!("{name} must be an unsigned integer"));
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{name} must be an unsigned integer"));
    }
    raw.parse::<usize>().map_err(|_| format!("{name} exceeds the host integer width"))
}

fn optional_string_list(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<Vec<String>>> {
    match map.get(key) {
        None => Ok(None),
        Some(Arr(items)) => {
            if items.len() > MAX_TERMS {
                return Err(format!("view.{key} exceeds {MAX_TERMS} entries"));
            }
            let mut values = Vec::with_capacity(items.len());
            let mut total = 0usize;
            for item in items {
                let Str(value) = item else {
                    return Err(format!("view.{key} must be an array of text"));
                };
                if value.len() > MAX_NAME {
                    return Err(format!("view.{key} entry exceeds {MAX_NAME} bytes"));
                }
                total = total.checked_add(value.len()).ok_or_else(|| format!("view.{key} exceeds {MAX_FILTER_BYTES} bytes"))?;
                if total > MAX_FILTER_BYTES {
                    return Err(format!("view.{key} exceeds {MAX_FILTER_BYTES} bytes"));
                }
                values.push(value.clone());
            }
            Ok(Some(values))
        }
        Some(_) => Err(format!("view.{key} must be an array of text")),
    }
}

fn optional_usize_list(map: &BTreeMap<String, Json>, key: &str) -> Result<Option<Vec<usize>>> {
    match map.get(key) {
        None => Ok(None),
        Some(Arr(items)) => {
            if items.len() > MAX_TERMS {
                return Err(format!("view.{key} exceeds {MAX_TERMS} entries"));
            }
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(expect_usize(item, &format!("view.{key}"))?);
            }
            Ok(Some(values))
        }
        Some(_) => Err(format!("view.{key} must be an array of unsigned integers")),
    }
}

fn render_view(model: &Model, artifact: &Json, view: &ViewReq) -> Result<Json> {
    let types = type_rows(model);
    let items = match view.collection.as_str() {
        "tensors" => page(view, &tensor_items(model), "tensor")?,
        "metadata" => page(view, &meta_items(model), "metadata")?,
        "types" => page(view, &type_items(&types), "type")?,
        "ops" => page(view, &op_items(model), "operator")?,
        "keyword_lists" => page(view, &word_items(model), "keyword list")?,
        "thresholds" => page(view, &threshold_items(model), "threshold")?,
        "graphs" => page(view, &graph_items(model), "graph")?,
        _ => return Err("unknown collection".into()),
    };
    Ok(obj(vec![
        ("kind", s("model-artifact")),
        ("parent_operation", s("inspect_model_artifact")),
        ("view", echo_view(view)),
        ("items", Arr(items)),
        ("source", artifact.clone()),
        ("counts", counts_json(model, types.len())),
        ("coverage", coverage_json(model)),
        ("limitations", Arr(model.limitations.iter().map(|item| s(item)).collect())),
    ]))
}

fn echo_view(view: &ViewReq) -> Json {
    let mut fields = vec![
        ("collection", s(&view.collection)),
        ("offset", Num(view.offset.to_string())),
        ("limit", Num(view.limit.to_string())),
    ];
    if let Some(values) = &view.indices {
        fields.push(("indices", Arr(values.iter().map(|value| Num(value.to_string())).collect())));
    }
    if let Some(values) = &view.names {
        fields.push(("names", Arr(values.iter().map(|value| s(value)).collect())));
    }
    if let Some(values) = &view.types {
        fields.push(("types", Arr(values.iter().map(|value| s(value)).collect())));
    }
    if let Some(values) = &view.keys {
        fields.push(("keys", Arr(values.iter().map(|value| s(value)).collect())));
    }
    if let Some(values) = &view.storage {
        fields.push(("storage_validation", Arr(values.iter().map(|value| s(value)).collect())));
    }
    if let Some(values) = &view.fields {
        fields.push(("fields", Arr(values.iter().map(|value| s(value)).collect())));
    }
    obj(fields)
}

struct Item {
    index: usize,
    name: String,
    type_name: String,
    storage: String,
    body: Json,
}

fn filter_set(values: &Option<Vec<String>>) -> Option<BTreeSet<&str>> {
    values.as_ref().map(|items| items.iter().map(String::as_str).collect())
}

fn filter_hit(filter: Option<&BTreeSet<&str>>, value: &str) -> bool {
    match filter {
        None => true,
        Some(values) => values.contains(value),
    }
}

fn page(view: &ViewReq, items: &[Item], noun: &str) -> Result<Vec<Json>> {
    let names = filter_set(&view.names);
    let keys = filter_set(&view.keys);
    let types = filter_set(&view.types);
    let storage = filter_set(&view.storage);
    let mut selected = Vec::new();
    if let Some(indices) = &view.indices {
        let mut by_index = BTreeMap::new();
        for item in items {
            by_index.insert(item.index, item);
        }
        for index in indices {
            let item = *by_index.get(index).ok_or_else(|| format!("{noun} index {index} was not found"))?;
            if filter_hit(names.as_ref(), &item.name)
                && filter_hit(keys.as_ref(), &item.name)
                && filter_hit(types.as_ref(), &item.type_name)
                && filter_hit(storage.as_ref(), &item.storage)
            {
                selected.push(item);
            }
        }
    } else {
        for item in items {
            if filter_hit(names.as_ref(), &item.name)
                && filter_hit(keys.as_ref(), &item.name)
                && filter_hit(types.as_ref(), &item.type_name)
                && filter_hit(storage.as_ref(), &item.storage)
            {
                selected.push(item);
            }
        }
    }
    if view.names.is_some() || view.keys.is_some() {
        let present: BTreeSet<&str> = items.iter().map(|item| item.name.as_str()).collect();
        if let Some(requested) = &view.names {
            for name in requested {
                if !present.contains(name.as_str()) {
                    return Err(format!("{noun} name {name} was not found"));
                }
            }
        }
        if let Some(requested) = &view.keys {
            for key in requested {
                if !present.contains(key.as_str()) {
                    return Err(format!("{noun} key {key} was not found"));
                }
            }
        }
    }
    let sliced = selected.into_iter().skip(view.offset).take(view.limit);
    Ok(sliced.map(|item| project(&item.body, view.fields.as_deref())).collect())
}

fn project(body: &Json, fields: Option<&[String]>) -> Json {
    let Some(fields) = fields else { return body.clone() };
    let Obj(map) = body else { return body.clone() };
    let mut kept = BTreeMap::new();
    if let Some(index) = map.get("index") {
        kept.insert("index".into(), index.clone());
    }
    for field in fields {
        if let Some(value) = map.get(field) {
            kept.insert(field.clone(), value.clone());
        }
    }
    Obj(kept.into())
}

fn tensor_items(model: &Model) -> Vec<Item> {
    model.tensors.iter().enumerate().map(|(index, tensor)| Item {
        index,
        name: tensor.name.clone(),
        type_name: tensor.type_name.clone(),
        storage: tensor.storage_validation.to_string(),
        body: render_tensor(index, tensor),
    }).collect()
}

fn meta_items(model: &Model) -> Vec<Item> {
    model.metadata.iter().enumerate().map(|(index, meta)| Item {
        index,
        name: meta.key.clone(),
        type_name: meta.type_name.clone(),
        storage: String::new(),
        body: render_meta(index, meta),
    }).collect()
}

fn type_items(rows: &[TypeRow]) -> Vec<Item> {
    rows.iter().enumerate().map(|(index, row)| Item {
        index,
        name: row.type_name.clone(),
        type_name: row.type_name.clone(),
        storage: String::new(),
        body: render_type(index, row),
    }).collect()
}

fn op_items(model: &Model) -> Vec<Item> {
    model.ops.iter().enumerate().map(|(index, op)| Item {
        index,
        name: op.op.clone(),
        type_name: op.op.clone(),
        storage: String::new(),
        body: render_op(index, op),
    }).collect()
}

fn word_items(model: &Model) -> Vec<Item> {
    model.keywords.iter().enumerate().map(|(index, words)| Item {
        index,
        name: words.source.clone(),
        type_name: String::new(),
        storage: String::new(),
        body: render_words(index, words),
    }).collect()
}

fn threshold_items(model: &Model) -> Vec<Item> {
    model.thresholds.iter().enumerate().map(|(index, threshold)| Item {
        index,
        name: threshold.name.clone(),
        type_name: threshold.kind.to_string(),
        storage: String::new(),
        body: render_threshold(index, threshold),
    }).collect()
}

fn graph_items(model: &Model) -> Vec<Item> {
    model.graphs.iter().enumerate().map(|(index, graph)| Item {
        index,
        name: graph.name.clone(),
        type_name: String::new(),
        storage: String::new(),
        body: render_graph(index, graph),
    }).collect()
}

fn add_meta(model: &mut Model, key: &str, type_name: &str, value: Json, source_offset: u64, source_length: u64) -> Result<()> {
    check_work()?;
    if model.metadata.len() >= MAX_ITEMS {
        return Err(format!("metadata exceeds {MAX_ITEMS}"));
    }
    let owned = key.to_string();
    if !model.metadata_keys.insert(owned.clone()) {
        return Err(format!("duplicate metadata key {key}"));
    }
    model.metadata.push(Meta {
        key: owned,
        type_name: type_name.into(),
        value,
        element_type: None,
        element_count: None,
        preview_complete: true,
        source_offset,
        source_length,
    });
    Ok(())
}

fn add_words(model: &mut Model, source: String, terms: Vec<String>) -> Result<()> {
    if terms.is_empty() {
        return Ok(());
    }
    if terms.len() > MAX_TERMS {
        model.keyword_coverage = "partial";
        model.limitations.push(format!("{source} has {} terms, above the {MAX_TERMS} term bound; the list was not retained", terms.len()));
        return Ok(());
    }
    push_item(&mut model.keywords, Words { source, terms, preview_complete: true }, "keyword lists")
}

fn add_threshold(model: &mut Model, source: String, name: String, value: Json, kind: &'static str) -> Result<()> {
    push_item(&mut model.thresholds, Thresh { source, name, value, kind }, "thresholds")
}

fn is_threshold_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("threshold") || key.contains("thresh")
}

fn note_number_list(model: &mut Model, source: &str, key: &str, numbers: &[Json], kind: &'static str) -> Result<()> {
    for (index, number) in numbers.iter().enumerate() {
        let origin = if numbers.len() == 1 {
            source.to_string()
        } else {
            format!("{source}[{index}]")
        };
        add_threshold(model, origin, key.to_string(), number.clone(), kind)?;
    }
    Ok(())
}

fn note_threshold_text(model: &mut Model, source: &str, key: &str, text: &str) -> Result<()> {
    if let Some(number) = parse_number(text) {
        add_threshold(model, format!("{source}:{key}"), key.to_string(), number, "text")?;
    } else if let Some(numbers) = numeric_list(text) {
        note_number_list(model, &format!("{source}:{key}"), key, &numbers, "text")?;
    } else {
        model.threshold_coverage = "partial";
        model.limitations.push(format!("{source} {key} is a threshold whose value was not decoded"));
    }
    Ok(())
}

fn text_prefix(bytes: &[u8]) -> Option<&str> {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    std::str::from_utf8(bytes.get(..end)?).ok().map(str::trim)
}

fn numeric_list(text: &str) -> Option<Vec<Json>> {
    let trimmed = text.trim();
    let body = trimmed.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(trimmed);
    if !body.contains(',') {
        return None;
    }
    let mut numbers = Vec::new();
    for part in body.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        numbers.push(parse_number(part)?);
        if numbers.len() > MAX_TERMS {
            return None;
        }
    }
    if numbers.len() < 2 {
        None
    } else {
        Some(numbers)
    }
}

fn is_label_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["label", "keyword", "class", "vocab", "token"].iter().any(|part| key.contains(part))
}

enum TermList {
    No,
    Yes(Vec<String>),
}

fn text_terms(bytes: &[u8]) -> TermList {
    if bytes.is_empty() || bytes.len() > 65_536 {
        return TermList::No;
    }
    let Ok(text) = std::str::from_utf8(bytes) else { return TermList::No };
    let text = text.trim_matches('\0').trim();
    if text.is_empty() || text.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t') {
        return TermList::No;
    }
    let pieces: Vec<&str> = if text.contains('\n') || text.contains('\r') {
        text.split(['\n', '\r']).filter(|line| !line.trim().is_empty()).collect()
    } else if text.contains(',') && text.split(',').count() > 1 && !text.contains(' ') {
        text.split(',').filter(|part| !part.is_empty()).collect()
    } else {
        return TermList::No;
    };
    if pieces.len() < 2 || pieces.iter().any(|part| part.trim().chars().count() > 80) {
        return TermList::No;
    }
    TermList::Yes(pieces.into_iter().map(|part| part.trim().to_string()).collect())
}

fn builtin_name(code: i32) -> String {
    const NAMES: &[&str] = &[
        "ADD", "AVERAGE_POOL_2D", "CONCATENATION", "CONV_2D", "DEPTHWISE_CONV_2D", "DEPTH_TO_SPACE", "DEQUANTIZE", "EMBEDDING_LOOKUP", "FLOOR", "FULLY_CONNECTED",
        "HASHTABLE_LOOKUP", "L2_NORMALIZATION", "L2_POOL_2D", "LOCAL_RESPONSE_NORMALIZATION", "LOGISTIC", "LSH_PROJECTION", "LSTM", "MAX_POOL_2D", "MUL", "RELU",
        "RELU_N1_TO_1", "RELU6", "RESHAPE", "RESIZE_BILINEAR", "RNN", "SOFTMAX", "SPACE_TO_DEPTH", "SVDF", "TANH", "CONCAT_EMBEDDINGS",
        "SKIP_GRAM", "CALL", "CUSTOM", "EMBEDDING_LOOKUP_SPARSE", "PAD", "UNIDIRECTIONAL_SEQUENCE_RNN", "GATHER", "BATCH_TO_SPACE_ND", "SPACE_TO_BATCH_ND", "TRANSPOSE",
        "MEAN", "SUB", "DIV", "SQUEEZE", "UNIDIRECTIONAL_SEQUENCE_LSTM", "STRIDED_SLICE", "BIDIRECTIONAL_SEQUENCE_RNN", "EXP", "TOPK_V2", "SPLIT",
        "LOG_SOFTMAX", "DELEGATE", "BIDIRECTIONAL_SEQUENCE_LSTM", "CAST", "PRELU", "MAXIMUM", "ARG_MAX", "MINIMUM", "LESS", "NEG",
        "PADV2", "GREATER", "GREATER_EQUAL", "LESS_EQUAL", "SELECT", "SLICE", "SIN", "TRANSPOSE_CONV", "SPARSE_TO_DENSE", "TILE",
        "EXPAND_DIMS", "EQUAL", "NOT_EQUAL", "LOG", "SUM", "SQRT", "RSQRT", "SHAPE", "POW", "ARG_MIN",
        "FAKE_QUANT", "REDUCE_PROD", "REDUCE_MAX", "PACK", "LOGICAL_OR", "ONE_HOT", "LOGICAL_AND", "LOGICAL_NOT", "UNPACK", "REDUCE_MIN",
        "FLOOR_DIV", "REDUCE_ANY", "SQUARE", "ZEROS_LIKE", "FILL", "FLOOR_MOD", "RANGE", "RESIZE_NEAREST_NEIGHBOR", "LEAKY_RELU", "SQUARED_DIFFERENCE",
        "MIRROR_PAD", "ABS", "SPLIT_V", "UNIQUE", "CEIL", "REVERSE_V2", "ADD_N", "GATHER_ND", "COS", "WHERE",
        "RANK", "ELU", "REVERSE_SEQUENCE", "MATRIX_DIAG", "QUANTIZE", "MATRIX_SET_DIAG", "ROUND", "HARD_SWISH", "IF", "WHILE",
        "NON_MAX_SUPPRESSION_V4", "NON_MAX_SUPPRESSION_V5", "SCATTER_ND", "SELECT_V2", "DENSIFY", "SEGMENT_SUM", "BATCH_MATMUL", "PLACEHOLDER_FOR_GREATER_OP_CODES",
        "CUMSUM", "CALL_ONCE", "BROADCAST_TO", "RFFT2D", "CONV_3D", "IMAG", "REAL", "COMPLEX_ABS", "HASHTABLE", "HASHTABLE_FIND",
        "HASHTABLE_IMPORT", "HASHTABLE_SIZE", "REDUCE_ALL", "CONV_3D_TRANSPOSE", "VAR_HANDLE", "READ_VARIABLE", "ASSIGN_VARIABLE", "BROADCAST_ARGS", "RANDOM_STANDARD_NORMAL", "BUCKETIZE",
        "RANDOM_UNIFORM", "MULTINOMIAL", "GELU", "DYNAMIC_UPDATE_SLICE", "RELU_0_TO_1", "UNSORTED_SEGMENT_PROD", "UNSORTED_SEGMENT_MAX", "UNSORTED_SEGMENT_SUM", "ATAN2", "UNSORTED_SEGMENT_MIN",
        "SIGN", "BITCAST", "BITWISE_XOR", "RIGHT_SHIFT", "STABLEHLO_LOGISTIC", "STABLEHLO_ADD", "STABLEHLO_DIVIDE", "STABLEHLO_MULTIPLY", "STABLEHLO_MAXIMUM", "STABLEHLO_RESHAPE",
        "STABLEHLO_CLAMP", "STABLEHLO_CONCATENATE", "STABLEHLO_BROADCAST_IN_DIM", "STABLEHLO_CONVOLUTION", "STABLEHLO_SLICE", "STABLEHLO_CUSTOM_CALL", "STABLEHLO_REDUCE", "STABLEHLO_ABS", "STABLEHLO_AND", "STABLEHLO_COSINE",
        "STABLEHLO_EXPONENTIAL", "STABLEHLO_FLOOR", "STABLEHLO_LOG", "STABLEHLO_MINIMUM", "STABLEHLO_NEGATE", "STABLEHLO_OR", "STABLEHLO_POWER", "STABLEHLO_REMAINDER", "STABLEHLO_RSQRT", "STABLEHLO_SELECT",
        "STABLEHLO_SUBTRACT", "STABLEHLO_TANH", "STABLEHLO_SCATTER", "STABLEHLO_COMPARE", "STABLEHLO_CONVERT", "STABLEHLO_DYNAMIC_SLICE", "STABLEHLO_DYNAMIC_UPDATE_SLICE", "STABLEHLO_PAD", "STABLEHLO_IOTA", "STABLEHLO_DOT_GENERAL",
        "STABLEHLO_REDUCE_WINDOW", "STABLEHLO_SORT", "STABLEHLO_WHILE", "STABLEHLO_GATHER", "STABLEHLO_TRANSPOSE", "DILATE", "STABLEHLO_RNG_BIT_GENERATOR", "REDUCE_WINDOW", "STABLEHLO_COMPOSITE", "STABLEHLO_SHIFT_LEFT",
        "STABLEHLO_CBRT", "STABLEHLO_CASE",
    ];
    if code >= 0 {
        if let Some(name) = NAMES.get(code as usize) {
            return (*name).to_string();
        }
    }
    format!("builtin_{code}")
}

fn tensor_type_name(code: i32) -> String {
    const NAMES: &[&str] = &[
        "FLOAT32", "FLOAT16", "INT32", "UINT8", "INT64", "STRING", "BOOL", "INT16", "COMPLEX64", "INT8",
        "FLOAT64", "COMPLEX128", "UINT64", "RESOURCE", "VARIANT", "UINT32", "UINT16", "INT4", "BFLOAT16",
        "INT2", "UINT4", "FLOAT8_E4M3FN", "FLOAT8_E5M2",
    ];
    if code >= 0 {
        if let Some(name) = NAMES.get(code as usize) {
            return (*name).to_string();
        }
    }
    format!("type_{code}")
}

fn fixed_width(type_id: i32) -> Option<u64> {
    Some(match type_id {
        0 | 2 | 15 => 4,
        1 | 7 | 16 | 18 => 2,
        3 | 6 | 9 | 21 | 22 => 1,
        4 | 8 | 10 | 12 => 8,
        11 => 16,
        _ => return None,
    })
}

struct Flat<'a> {
    data: &'a [u8],
}

impl<'a> Flat<'a> {
    fn bytes(&self, at: usize, len: usize) -> Result<&'a [u8]> {
        self.data.get(at..at.checked_add(len).ok_or("offset overflow")?).ok_or_else(|| format!("truncated at {at}"))
    }
    fn u8(&self, at: usize) -> Result<u8> {
        self.data.get(at).copied().ok_or_else(|| format!("truncated at {at}"))
    }
    fn u16(&self, at: usize) -> Result<u16> {
        Ok(u16::from_le_bytes(self.bytes(at, 2)?.try_into().unwrap()))
    }
    fn u32(&self, at: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(at, 4)?.try_into().unwrap()))
    }
    fn i32(&self, at: usize) -> Result<i32> {
        Ok(i32::from_le_bytes(self.bytes(at, 4)?.try_into().unwrap()))
    }
    fn i64(&self, at: usize) -> Result<i64> {
        Ok(i64::from_le_bytes(self.bytes(at, 8)?.try_into().unwrap()))
    }
    fn f32(&self, at: usize) -> Result<f32> {
        Ok(f32::from_le_bytes(self.bytes(at, 4)?.try_into().unwrap()))
    }
    fn root(&self) -> Result<usize> {
        if self.data.len() < 8 {
            return Err("flatbuffer model is shorter than a header".into());
        }
        if &self.data[4..8] != b"TFL3" {
            return Err("flatbuffer model identifier is not TFL3".into());
        }
        let root = self.u32(0)? as usize;
        if root < 8 || root.checked_add(4).ok_or("root overflow")? > self.data.len() {
            return Err("root table is outside the file".into());
        }
        Ok(root)
    }
    fn table(&self, table: usize) -> Result<(usize, usize, usize)> {
        let soff = self.i32(table)? as i64;
        let vtable = (table as i64).checked_sub(soff).ok_or("vtable offset is outside the file")?;
        if vtable < 0 {
            return Err("vtable offset is outside the file".into());
        }
        let vtable = vtable as usize;
        let vsize = self.u16(vtable)? as usize;
        let tsize = self.u16(vtable + 2)? as usize;
        if vsize < 4 || vsize % 2 != 0 || tsize < 4 {
            return Err(format!("table descriptor is not a valid size pair at {table}: vsize {vsize} tsize {tsize} soffset {soff}"));
        }
        if vtable.checked_add(vsize).ok_or("vtable overflow")? > self.data.len() {
            return Err(format!("vtable extends outside the file at {vtable} size {vsize} from table {table}"));
        }
        if table.checked_add(tsize).ok_or("table overflow")? > self.data.len() {
            return Err("table extends outside the file".into());
        }
        Ok((vtable, vsize, tsize))
    }
    fn field(&self, table: usize, index: usize, width: usize) -> Result<Option<usize>> {
        let (vtable, vsize, tsize) = self.table(table)?;
        let slot = 4usize.checked_add(index.checked_mul(2).ok_or("field overflow")?).ok_or("field overflow")?;
        if slot + 2 > vsize {
            return Ok(None);
        }
        let relative = self.u16(vtable + slot)? as usize;
        if relative == 0 {
            return Ok(None);
        }
        if relative.checked_add(width).ok_or("field width overflow")? > tsize {
            return Err("field extends outside its table".into());
        }
        Ok(Some(table + relative))
    }
    fn follow(&self, at: usize) -> Result<Option<usize>> {
        let relative = self.u32(at)? as usize;
        if relative == 0 {
            return Ok(None);
        }
        Ok(Some(at.checked_add(relative).ok_or("offset overflow")?))
    }
    fn vector(&self, at: usize) -> Result<(usize, usize)> {
        let len = self.u32(at)? as usize;
        if len > MAX_ITEMS {
            return Err(format!("vector length {len} exceeds {MAX_ITEMS}"));
        }
        let start = at.checked_add(4).ok_or("vector offset overflow")?;
        Ok((len, start))
    }
    fn offset_field(&self, table: usize, index: usize) -> Result<Option<usize>> {
        match self.field(table, index, 4)? {
            Some(at) => self.follow(at),
            None => Ok(None),
        }
    }
    fn string_at(&self, at: usize) -> Result<String> {
        let (len, start) = self.vector(at)?;
        if len > MAX_NAME {
            return Err(format!("string length {len} exceeds {MAX_NAME}"));
        }
        let bytes = self.bytes(start, len)?;
        std::str::from_utf8(bytes).map(|value| value.to_string()).map_err(|_| "string is not UTF-8".into())
    }
    fn ensure_span(&self, start: usize, count: usize, width: usize) -> Result<()> {
        let bytes = count.checked_mul(width).ok_or("vector extent overflow")?;
        let end = start.checked_add(bytes).ok_or("vector extent overflow")?;
        if end > self.data.len() {
            return Err("vector extends outside the file".into());
        }
        Ok(())
    }
    fn i32_vector(&self, at: usize) -> Result<Vec<i32>> {
        let (len, start) = self.vector(at)?;
        self.ensure_span(start, len, 4)?;
        let mut values = Vec::with_capacity(len);
        for index in 0..len {
            values.push(self.i32(scaled_index(start, index, 4)?)?);
        }
        Ok(values)
    }
    fn f32_vector(&self, at: usize) -> Result<Vec<f32>> {
        let (len, start) = self.vector(at)?;
        self.ensure_span(start, len, 4)?;
        let mut values = Vec::with_capacity(len);
        for index in 0..len {
            values.push(self.f32(scaled_index(start, index, 4)?)?);
        }
        Ok(values)
    }
    fn i64_vector(&self, at: usize) -> Result<Vec<i64>> {
        let (len, start) = self.vector(at)?;
        self.ensure_span(start, len, 8)?;
        let mut values = Vec::with_capacity(len);
        for index in 0..len {
            values.push(self.i64(scaled_index(start, index, 8)?)?);
        }
        Ok(values)
    }
}

struct BufferBytes {
    file_offset: Option<u64>,
    length: usize,
    external: Option<u64>,
    keep: bool,
}

fn parse_tflite(data: &[u8]) -> Result<Model> {
    let flat = Flat { data };
    let root = flat.root()?;
    let mut model = empty_model("tflite");
    if let Some(at) = flat.field(root, 0, 4)? {
        let version = flat.u32(at)? as u64;
        model.version = Some(version);
        add_meta(&mut model, "model.version", "UINT", Num(version.to_string()), at as u64, 4)?;
    }
    add_meta(&mut model, "schema.identifier", "STRING", s("TFL3"), 4, 4)?;
    let mut opcodes = Vec::new();
    if let Some(list) = flat.offset_field(root, 1)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(code) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("operator code entry is absent".into());
            };
            let deprecated = match flat.field(code, 0, 1)? {
                Some(at) => flat.u8(at)? as i8 as i32,
                None => 0,
            };
            let custom = match flat.offset_field(code, 1)? {
                Some(at) => Some(flat.string_at(at)?),
                None => None,
            };
            let builtin = match flat.field(code, 3, 4)? {
                Some(at) => flat.i32(at)?,
                None => 0,
            };
            opcodes.push((deprecated, builtin, custom));
        }
    }
    let mut buffers = Vec::new();
    if let Some(list) = flat.offset_field(root, 4)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(table) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("buffer entry is absent".into());
            };
            let (mut file_offset, mut length) = match flat.offset_field(table, 0)? {
                Some(vector) => {
                    let (len, data_at) = flat.vector(vector)?;
                    let end = data_at.checked_add(len).ok_or("buffer data overflow")?;
                    if end > data.len() {
                        return Err("buffer data extends outside the file".into());
                    }
                    (Some(data_at as u64), len)
                }
                None => (None, 0),
            };
            let mut external = None;
            if length == 0 {
                if let (Some(offset_at), Some(size_at)) = (flat.field(table, 1, 8)?, flat.field(table, 2, 8)?) {
                    let declared = u64::from_le_bytes(flat.bytes(size_at, 8)?.try_into().unwrap());
                    let offset = u64::from_le_bytes(flat.bytes(offset_at, 8)?.try_into().unwrap());
                    if declared > 0 {
                        let end = offset.checked_add(declared).ok_or("buffer extent overflow")?;
                        if offset > 1 && end <= data.len() as u64 {
                            file_offset = Some(offset);
                            length = usize::try_from(declared).map_err(|_| "buffer length is not addressable")?;
                        } else {
                            external = Some(declared);
                            model.external_payload = true;
                        }
                    }
                }
            }
            buffers.push(BufferBytes { file_offset, length, external, keep: false });
        }
    }
    if let Some(at) = flat.offset_field(root, 3)? {
        let text = flat.string_at(at)?;
        add_meta(&mut model, "description", "STRING", s(&text), at as u64, text.len() as u64)?;
    }
    let externals = load_external_buffers(&flat, root)?;
    if let Some(list) = flat.offset_field(root, 2)? {
        let (len, start) = flat.vector(list)?;
        for graph_index in 0..len {
            let Some(graph) = flat.follow(scaled_index(start, graph_index, 4)?)? else {
                return Err("subgraph entry is absent".into());
            };
            parse_subgraph(&flat, &mut model, &opcodes, &buffers, &externals, graph, graph_index)?;
        }
    }
    let mut metadata_buffers = Vec::new();
    if let Some(list) = flat.offset_field(root, 6)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(table) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("metadata entry is absent".into());
            };
            let name = match flat.offset_field(table, 0)? {
                Some(at) => flat.string_at(at)?,
                None => String::new(),
            };
            let buffer = match flat.field(table, 1, 4)? {
                Some(at) => flat.u32(at)? as usize,
                None => return Err("metadata entry is missing its buffer index".into()),
            };
            add_meta(&mut model, &format!("metadata.{name}"), "BUFFER", Num(buffer.to_string()), table as u64, 0)?;
            metadata_buffers.push((name, buffer));
        }
    }
    classify_buffers(data, &mut model, &mut buffers, &metadata_buffers)?;
    for buffer in &buffers {
        if !buffer.keep && buffer.length > 0 {
            if let Some(start) = buffer.file_offset {
                let start = usize::try_from(start).map_err(|_| "buffer offset is not addressable")?;
                let end = start.checked_add(buffer.length).ok_or("buffer extent overflow")?;
                model.payloads.push((start, end));
            }
        }
    }
    Ok(model)
}

struct ExternalSlice {
    group: usize,
    group_known: bool,
    group_name: String,
    offset: u64,
    length: u64,
    packing: String,
}

fn brief_text(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars().take(128) {
        if ch.is_control() { out.push(' '); } else { out.push(ch); }
    }
    if text.chars().nth(128).is_some() {
        out.push_str("...");
    }
    out
}

fn external_where(id: u32, slice: &ExternalSlice) -> String {
    let group = if slice.group_known {
        let name = brief_text(&slice.group_name);
        if name.is_empty() { format!("group {}", slice.group) } else { format!("group {name}") }
    } else {
        format!("group index {} is outside the group table", slice.group)
    };
    let packing = if slice.packing.is_empty() { String::new() } else { format!(", packing {}", brief_text(&slice.packing)) };
    format!("id {id}, {group}, offset {}, length {}{packing}", slice.offset, slice.length)
}

fn load_external_buffers(flat: &Flat, root: usize) -> Result<BTreeMap<u32, ExternalSlice>> {
    let mut groups = Vec::new();
    if let Some(list) = flat.offset_field(root, 8)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(table) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("external buffer group entry is absent".into());
            };
            let name = match flat.offset_field(table, 0)? {
                Some(at) => flat.string_at(at)?,
                None => String::new(),
            };
            groups.push(name);
        }
    }
    let mut buffers = BTreeMap::new();
    if let Some(list) = flat.offset_field(root, 9)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(table) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("external buffer entry is absent".into());
            };
            let id = match flat.field(table, 0, 4)? {
                Some(at) => flat.u32(at)?,
                None => 0,
            };
            if id == 0 {
                return Err("external buffer id 0 is reserved".into());
            }
            let group = match flat.field(table, 1, 4)? {
                Some(at) => flat.u32(at)? as usize,
                None => 0,
            };
            let offset = match flat.field(table, 2, 8)? {
                Some(at) => u64::from_le_bytes(flat.bytes(at, 8)?.try_into().unwrap()),
                None => 0,
            };
            let length = match flat.field(table, 3, 8)? {
                Some(at) => u64::from_le_bytes(flat.bytes(at, 8)?.try_into().unwrap()),
                None => 0,
            };
            let packing = match flat.offset_field(table, 4)? {
                Some(at) => flat.string_at(at)?,
                None => String::new(),
            };
            let group_known = group < groups.len();
            let group_name = if group_known { groups[group].clone() } else { String::new() };
            if buffers.insert(id, ExternalSlice { group, group_known, group_name, offset, length, packing }).is_some() {
                return Err(format!("duplicate external buffer id {id}"));
            }
        }
    }
    Ok(buffers)
}

fn parse_subgraph(flat: &Flat, model: &mut Model, opcodes: &[(i32, i32, Option<String>)], buffers: &[BufferBytes], externals: &BTreeMap<u32, ExternalSlice>, graph: usize, graph_index: usize) -> Result<()> {
    let mut tensor_tables = Vec::new();
    if let Some(list) = flat.offset_field(graph, 0)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(table) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("tensor entry is absent".into());
            };
            tensor_tables.push(table);
        }
    }
    let inputs = match flat.offset_field(graph, 1)? {
        Some(at) => flat.i32_vector(at)?,
        None => Vec::new(),
    };
    let outputs = match flat.offset_field(graph, 2)? {
        Some(at) => flat.i32_vector(at)?,
        None => Vec::new(),
    };
    let base = model.tensors.len();
    for (local, table) in tensor_tables.iter().copied().enumerate() {
        let tensor = read_tensor(flat, buffers, externals, graph_index, local, table, &inputs, &outputs)?;
        if let Some(buffer) = tensor_buffer_index(flat, table)? {
            if buffer < buffers.len() {
                let _ = buffer;
            }
        }
        if tensor.values_external {
            model.external_payload = true;
        }
        push_item(&mut model.tensors, tensor, "tensors")?;
    }
    let mut op_count = 0usize;
    if let Some(list) = flat.offset_field(graph, 3)? {
        let (len, start) = flat.vector(list)?;
        for index in 0..len {
            let Some(table) = flat.follow(scaled_index(start, index, 4)?)? else {
                return Err("operator entry is absent".into());
            };
            let op = read_operator(flat, model, opcodes, table, graph_index, tensor_tables.len(), index)?;
            push_item(&mut model.ops, op, "operators")?;
            op_count += 1;
        }
    }
    let name = match flat.offset_field(graph, 4)? {
        Some(at) => flat.string_at(at)?,
        None => String::new(),
    };
    for index in inputs.iter().chain(outputs.iter()) {
        if *index >= 0 && *index as usize >= tensor_tables.len() {
            return Err(format!("subgraph tensor index {index} is outside the subgraph"));
        }
    }
    push_item(&mut model.graphs, Graph {
        name,
        inputs: inputs.iter().map(|value| Num(value.to_string())).collect(),
        outputs: outputs.iter().map(|value| Num(value.to_string())).collect(),
        ops: op_count,
        tensors: model.tensors.len() - base,
    }, "graphs")?;
    let _ = base;
    Ok(())
}

fn tensor_buffer_index(flat: &Flat, table: usize) -> Result<Option<usize>> {
    match flat.field(table, 2, 4)? {
        Some(at) => Ok(Some(flat.u32(at)? as usize)),
        None => Ok(Some(0)),
    }
}

fn read_tensor(flat: &Flat, buffers: &[BufferBytes], externals: &BTreeMap<u32, ExternalSlice>, graph: usize, local: usize, table: usize, inputs: &[i32], outputs: &[i32]) -> Result<Tensor> {
    let (_, _, tsize) = flat.table(table)?;
    let static_shape = match flat.offset_field(table, 0)? {
        Some(at) => Some(flat.i32_vector(at)?.into_iter().map(|dim| dim.to_string()).collect()),
        None => None,
    };
    let signature = match flat.offset_field(table, 7)? {
        Some(at) => Some(flat.i32_vector(at)?.into_iter().map(|dim| dim.to_string()).collect::<Vec<_>>()),
        None => None,
    };
    let shape = match signature {
        Some(dims) if !dims.is_empty() => Some(dims),
        _ => static_shape,
    };
    let type_id = match flat.field(table, 1, 1)? {
        Some(at) => flat.u8(at)? as i8 as i32,
        None => 0,
    };
    let buffer_index = match flat.field(table, 2, 4)? {
        Some(at) => flat.u32(at)? as usize,
        None => 0,
    };
    if buffer_index >= buffers.len() && !buffers.is_empty() {
        return Err(format!("tensor buffer index {buffer_index} is outside the buffer table"));
    }
    let name = match flat.offset_field(table, 3)? {
        Some(at) => flat.string_at(at)?,
        None => String::new(),
    };
    let external_id = match flat.field(table, 10, 4)? {
        Some(at) => flat.u32(at)?,
        None => 0,
    };
    let quantization = read_quant(flat, table)?;
    let buffer = buffers.get(buffer_index);
    let (file_offset, byte_length, values_external, external_detail) = if external_id != 0 {
        let slice = externals.get(&external_id).ok_or_else(|| format!("tensor {name} external buffer id {external_id} was not declared"))?;
        (None, Some(slice.length), true, Some(external_where(external_id, slice)))
    } else {
        match buffer {
            Some(buffer) if buffer.length > 0 => (buffer.file_offset, Some(buffer.length as u64), false, None),
            Some(buffer) if buffer.external.is_some() => (None, buffer.external, true, Some(format!("legacy buffer declared {} bytes", buffer.external.unwrap_or(0)))),
            _ => (None, None, false, None),
        }
    };
    let elements = elements_of(&shape);
    let (state, validation) = storage_state(type_id, elements, byte_length, values_external);
    Ok(Tensor {
        graph,
        graph_index: local,
        name,
        type_name: tensor_type_name(type_id),
        type_id: Some(type_id as i64),
        shape,
        data_offset: file_offset,
        file_offset,
        byte_length,
        elements,
        byte_length_state: state,
        storage_validation: validation,
        source_offset: table as u64,
        source_length: tsize as u64,
        is_input: inputs.contains(&(local as i32)),
        is_output: outputs.contains(&(local as i32)),
        is_initializer: byte_length.is_some(),
        is_value: false,
        quantization,
        buffer_index: if buffers.is_empty() { None } else { Some(buffer_index) },
        values_external,
        external_detail,
    })
}

fn tflite_storage_bytes(type_id: i32, elements: u128) -> Option<u128> {
    let bits = match type_id {
        17 | 20 => 4,
        19 => 2,
        _ => {
            let width = fixed_width(type_id)?;
            return elements.checked_mul(width as u128);
        }
    };
    elements.checked_mul(bits as u128)?.checked_add(7).map(|bits| bits / 8)
}

fn storage_state(type_id: i32, elements: Option<u128>, byte_length: Option<u64>, external: bool) -> (&'static str, &'static str) {
    let Some(byte_length) = byte_length else {
        return ("unknown", "unknown");
    };
    if external {
        return ("declared", "unknown");
    }
    match elements.and_then(|count| tflite_storage_bytes(type_id, count)) {
        Some(expected) => ("declared", if expected == byte_length as u128 { "consistent" } else { "unknown" }),
        None => ("declared", "unknown"),
    }
}

fn read_quant(flat: &Flat, tensor: usize) -> Result<Option<Quant>> {
    let Some(table) = flat.offset_field(tensor, 4)? else { return Ok(None) };
    let mins = match flat.offset_field(table, 0)? {
        Some(at) => flat.f32_vector(at)?,
        None => Vec::new(),
    };
    let maxes = match flat.offset_field(table, 1)? {
        Some(at) => flat.f32_vector(at)?,
        None => Vec::new(),
    };
    let scales = match flat.offset_field(table, 2)? {
        Some(at) => flat.f32_vector(at)?,
        None => Vec::new(),
    };
    let zeros = match flat.offset_field(table, 3)? {
        Some(at) => flat.i64_vector(at)?,
        None => Vec::new(),
    };
    if mins.is_empty() && maxes.is_empty() && scales.is_empty() && zeros.is_empty() {
        return Ok(None);
    }
    let quantized_dimension = match flat.field(table, 6, 4)? {
        Some(at) => flat.i32(at)?,
        None => 0,
    };
    let min_count = mins.len();
    let max_count = maxes.len();
    let scale_count = scales.len();
    let zero_count = zeros.len();
    let per_axis = min_count > 1 || max_count > 1 || scale_count > 1 || zero_count > 1;
    let complete = min_count <= 16 && max_count <= 16 && scale_count <= 16 && zero_count <= 16;
    Ok(Some(Quant {
        min: mins.into_iter().take(16).collect(),
        max: maxes.into_iter().take(16).collect(),
        scale: scales.into_iter().take(16).collect(),
        zero_point: zeros.into_iter().take(16).collect(),
        scale_count,
        zero_count,
        quantized_dimension: if per_axis || quantized_dimension != 0 { Some(quantized_dimension) } else { None },
        complete,
    }))
}

fn read_operator(flat: &Flat, model: &mut Model, opcodes: &[(i32, i32, Option<String>)], table: usize, graph: usize, tensor_count: usize, local: usize) -> Result<Op> {
    let (_, _, tsize) = flat.table(table)?;
    let opcode_index = match flat.field(table, 0, 4)? {
        Some(at) => flat.u32(at)?,
        None => 0,
    };
    let (deprecated, builtin, custom) = opcodes.get(opcode_index as usize).ok_or_else(|| format!("opcode index {opcode_index} is outside the operator code table"))?.clone();
    let effective = builtin.max(deprecated);
    let op_name = if custom.as_ref().map(|value| !value.is_empty()).unwrap_or(false) && (effective == 0 || effective == 32) {
        custom.clone().unwrap()
    } else if effective == 32 {
        custom.clone().unwrap_or_else(|| "CUSTOM".into())
    } else {
        builtin_name(effective)
    };
    let inputs = match flat.offset_field(table, 1)? {
        Some(at) => flat.i32_vector(at)?,
        None => Vec::new(),
    };
    let outputs = match flat.offset_field(table, 2)? {
        Some(at) => flat.i32_vector(at)?,
        None => Vec::new(),
    };
    for index in inputs.iter().chain(outputs.iter()) {
        if *index < -1 || (*index >= 0 && *index as usize >= tensor_count) {
            return Err(format!("operator tensor index {index} is outside the subgraph"));
        }
    }
    if let Some(vector) = flat.offset_field(table, 5)? {
        let format = match flat.field(table, 6, 1)? {
            Some(at) => flat.u8(at)? as i8,
            None => 0,
        };
        let (len, start) = flat.vector(vector)?;
        let bytes = flat.bytes(start, len)?;
        if format != 0 {
            model.threshold_coverage = "partial";
            model.limitations.push(format!("graph {graph} operator {local} custom options use format {format}, which was not decoded"));
        } else if !bytes.is_empty() {
            match flex_parse(bytes) {
                Ok(value) => {
                    let source = format!("graph:{graph}:op:{local}");
                    if walk_flex(&value, "", &source, model)? {
                        model.threshold_coverage = "partial";
                        model.limitations.push(format!("{source} contained a binary blob that was not interpreted"));
                    }
                }
                Err(error) => {
                    model.threshold_coverage = "partial";
                    model.limitations.push(format!("graph {graph} operator {local} custom options were not decoded: {error}"));
                }
            }
        }
    }
    Ok(Op {
        graph,
        op: op_name,
        opcode_index: Some(opcode_index as u64),
        custom_code: custom,
        inputs: inputs.into_iter().map(|value| Num(value.to_string())).collect(),
        outputs: outputs.into_iter().map(|value| Num(value.to_string())).collect(),
        source_offset: table as u64,
        source_length: tsize as u64,
    })
}

fn classify_buffers(data: &[u8], model: &mut Model, buffers: &mut [BufferBytes], metadata: &[(String, usize)]) -> Result<()> {
    for (name, index) in metadata {
        let Some(buffer) = buffers.get_mut(*index) else {
            return Err(format!("metadata buffer index {index} is outside the buffer table"));
        };
        if let Some(bytes) = buffer_slice(data, buffer)? {
            if is_threshold_key(name) {
                if let Some(text) = text_prefix(bytes) {
                    note_threshold_text(model, "metadata", name, text)?;
                } else {
                    model.threshold_coverage = "partial";
                    model.limitations.push(format!("metadata {name} is a threshold whose value was not decoded"));
                }
            }
            if let TermList::Yes(terms) = text_terms(bytes) {
                buffer.keep = true;
                add_words(model, format!("metadata:{name}"), terms)?;
            }
        } else if buffer.external.is_some() {
            let declared = buffer.external.unwrap_or(0);
            model.external_payload = true;
            model.keyword_coverage = "partial";
            model.threshold_coverage = "partial";
            model.limitations.push(format!("metadata {name} is stored externally ({declared} bytes were not read)"));
            if is_threshold_key(name) {
                model.limitations.push(format!("metadata {name} is an external threshold; its value was not read"));
            }
            if is_label_key(name) {
                model.limitations.push(format!("metadata {name} stores terms externally; those bytes were not read"));
            }
        } else if is_threshold_key(name) {
            model.threshold_coverage = "partial";
            model.limitations.push(format!("metadata {name} is a threshold whose value was not decoded"));
        }
    }
    let tensor_count = model.tensors.len();
    for index in 0..tensor_count {
        let tensor_type = model.tensors[index].type_id.unwrap_or(0) as i32;
        let tensor_name = model.tensors[index].name.clone();
        let graph = model.tensors[index].graph;
        let local = model.tensors[index].graph_index;
        let elements = model.tensors[index].elements;
        let label_name = is_label_key(&tensor_name);
        let threshold_name = is_threshold_key(&tensor_name);
        if model.tensors[index].values_external {
            let detail = model.tensors[index].external_detail.clone().unwrap_or_else(|| "bytes were not read".into());
            model.external_payload = true;
            model.limitations.push(format!("tensor {tensor_name} stores values externally; those bytes were not read ({detail})"));
            if threshold_name {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("tensor {tensor_name} is an external threshold; its value was not read"));
            }
            if label_name || tensor_type == 5 {
                model.keyword_coverage = "partial";
                model.limitations.push(format!("tensor {tensor_name} stores terms externally; those bytes were not read"));
            }
            continue;
        }
        let Some(buffer_index) = model.tensors[index].buffer_index else { continue };
        let Some(buffer) = buffers.get_mut(buffer_index) else { continue };
        let Some(bytes) = buffer_slice(data, buffer)? else {
            if threshold_name && elements != Some(0) {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("tensor {tensor_name} is a threshold whose value was not decoded"));
            }
            continue;
        };
        if tensor_type == 5 {
            match tflite_strings(bytes) {
                Ok(terms) => {
                    buffer.keep = true;
                    if elements.map(|count| count == terms.len() as u128).unwrap_or(false) {
                        model.tensors[index].storage_validation = "consistent";
                    }
                    add_words(model, format!("tensor:g{graph}:{local}:{tensor_name}"), terms)?;
                }
                Err(error) => {
                    model.keyword_coverage = "partial";
                    model.limitations.push(format!("string tensor {tensor_name} was not decoded: {error}"));
                }
            }
        } else if label_name {
            if let TermList::Yes(terms) = text_terms(bytes) {
                buffer.keep = true;
                add_words(model, format!("tensor:g{graph}:{local}:{tensor_name}"), terms)?;
            }
        }
        if threshold_name && elements != Some(0) {
            if let Some((values, total)) = buffer_numbers(tensor_type, bytes)? {
                let expected = elements.unwrap_or(total as u128);
                if values.is_empty() || expected != total as u128 || total > MAX_TERMS {
                    model.threshold_coverage = "partial";
                    model.limitations.push(format!("tensor {tensor_name} retained {} of {total} threshold values", values.len()));
                }
                let kind = if matches!(tensor_type, 0 | 10) { "float" } else { "int" };
                if values.len() == 1 && total == 1 {
                    add_threshold(model, format!("tensor:g{graph}:{local}:{tensor_name}"), tensor_name, values[0].clone(), kind)?;
                } else if !values.is_empty() {
                    note_number_list(model, &format!("tensor:g{graph}:{local}:{tensor_name}"), &tensor_name, &values, kind)?;
                }
            } else {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("tensor {tensor_name} is a threshold whose value was not decoded"));
            }
        }
    }
    Ok(())
}

fn buffer_slice<'a>(data: &'a [u8], buffer: &BufferBytes) -> Result<Option<&'a [u8]>> {
    match buffer.file_offset {
        Some(offset) if buffer.length > 0 => {
            let start = usize::try_from(offset).map_err(|_| "buffer offset is not addressable")?;
            let end = start.checked_add(buffer.length).ok_or("buffer slice is outside the file")?;
            data.get(start..end).map(Some).ok_or_else(|| "buffer slice is outside the file".into())
        }
        _ => Ok(None),
    }
}

fn tflite_strings(bytes: &[u8]) -> Result<Vec<String>> {
    if bytes.len() < 8 {
        return Err("string tensor is shorter than its count and offset table".into());
    }
    let count = i32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if count < 0 || count as usize > MAX_TERMS {
        return Err(format!("string tensor count {count} exceeds {MAX_TERMS}"));
    }
    let count = count as usize;
    let table = count.checked_add(1).and_then(|items| items.checked_mul(4)).and_then(|bytes| bytes.checked_add(4)).ok_or("string tensor offset table overflow")?;
    if bytes.len() < table {
        return Err("string tensor offset table is truncated".into());
    }
    let mut offsets = Vec::with_capacity(count + 1);
    for index in 0..=count {
        check_work()?;
        let at = scaled_index(4, index, 4)?;
        let end = at.checked_add(4).ok_or("string tensor offset overflow")?;
        let offset = i32::from_le_bytes(bytes.get(at..end).ok_or("string tensor offset table is truncated")?.try_into().unwrap());
        if offset < 0 {
            return Err("string tensor offset is negative".into());
        }
        offsets.push(offset as usize);
    }
    let mut terms = Vec::with_capacity(count);
    for pair in offsets.windows(2) {
        let (start, end) = (pair[0], pair[1]);
        if end < start || end > bytes.len() {
            return Err("string tensor offset is outside the buffer".into());
        }
        let text = std::str::from_utf8(&bytes[start..end]).map_err(|_| "string tensor value is not UTF-8")?;
        terms.push(text.to_string());
    }
    Ok(terms)
}

fn buffer_numbers(type_id: i32, bytes: &[u8]) -> Result<Option<(Vec<Json>, usize)>> {
    let width = match type_id {
        0 | 2 | 15 => 4usize,
        4 | 10 | 12 => 8,
        7 | 16 => 2,
        3 | 9 => 1,
        _ => return Ok(None),
    };
    if bytes.is_empty() || bytes.len() % width != 0 {
        return Ok(None);
    }
    let mut values = Vec::new();
    let mut total = 0usize;
    for chunk in bytes.chunks(width) {
        check_work()?;
        let Some((_, number)) = scalar_number(type_id, chunk) else { return Ok(None) };
        total += 1;
        if values.len() < MAX_TERMS {
            values.push(number);
        }
    }
    Ok(Some((values, total)))
}

fn scalar_number(type_id: i32, bytes: &[u8]) -> Option<(&'static str, Json)> {
    match type_id {
        0 if bytes.len() == 4 => {
            let value = f32::from_le_bytes(bytes.try_into().ok()?);
            value.is_finite().then(|| ("float", Num(format!("{value}"))))
        }
        10 if bytes.len() == 8 => {
            let value = f64::from_le_bytes(bytes.try_into().ok()?);
            value.is_finite().then(|| ("float", Num(format!("{value}"))))
        }
        2 if bytes.len() == 4 => Some(("int", Num(i32::from_le_bytes(bytes.try_into().ok()?).to_string()))),
        15 if bytes.len() == 4 => Some(("int", Num(u32::from_le_bytes(bytes.try_into().ok()?).to_string()))),
        4 if bytes.len() == 8 => Some(("int", Num(i64::from_le_bytes(bytes.try_into().ok()?).to_string()))),
        12 if bytes.len() == 8 => Some(("int", Num(u64::from_le_bytes(bytes.try_into().ok()?).to_string()))),
        7 if bytes.len() == 2 => Some(("int", Num(i16::from_le_bytes(bytes.try_into().ok()?).to_string()))),
        16 if bytes.len() == 2 => Some(("int", Num(u16::from_le_bytes(bytes.try_into().ok()?).to_string()))),
        9 if bytes.len() == 1 => Some(("int", Num((bytes[0] as i8).to_string()))),
        3 if bytes.len() == 1 => Some(("int", Num(bytes[0].to_string()))),
        _ => None,
    }
}

enum Flex {
    Null,
    Int(i64),
    Uint(u64),
    Float(f64),
    Bool(bool),
    Str(String),
    Map(Vec<(String, Flex)>),
    List(Vec<Flex>),
    Blob,
}

fn flex_parse(data: &[u8]) -> Result<Flex> {
    if data.len() < 3 {
        return Err("custom options are shorter than a value".into());
    }
    let width_code = *data.last().unwrap();
    if width_code > 3 {
        return Err("custom options width is not 1, 2, 4, or 8 bytes".into());
    }
    let parent = 1usize << width_code;
    let type_at = data.len() - 2;
    if type_at < parent {
        return Err("custom options are truncated".into());
    }
    let packed = data[type_at];
    read_flex(data, type_at - parent, packed, parent, 0)
}

fn read_uint(data: &[u8], pos: usize, width: usize) -> Result<u64> {
    let bytes = data.get(pos..pos.checked_add(width).ok_or("offset overflow")?).ok_or("custom options are truncated")?;
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate() {
        value |= (*byte as u64) << (8 * index);
    }
    Ok(value)
}

fn sign_extend(value: u64, width: usize) -> i64 {
    let bits = width.saturating_mul(8);
    if bits == 0 || bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

fn read_float(data: &[u8], pos: usize, width: usize) -> Result<f64> {
    match width {
        4 => Ok(f32::from_le_bytes(data.get(pos..pos + 4).ok_or("float is truncated")?.try_into().unwrap()) as f64),
        8 => Ok(f64::from_le_bytes(data.get(pos..pos + 8).ok_or("float is truncated")?.try_into().unwrap())),
        other => Err(format!("float width {other} is not 4 or 8")),
    }
}

fn indirect(data: &[u8], pos: usize, width: usize) -> Result<usize> {
    let offset = read_uint(data, pos, width)? as usize;
    pos.checked_sub(offset).ok_or_else(|| "custom options offset is out of range".into())
}

fn read_cstr(data: &[u8], pos: usize) -> Result<String> {
    let rest = data.get(pos..).ok_or("key is outside custom options")?;
    let end = rest.iter().position(|byte| *byte == 0).ok_or("key is not terminated")?;
    if end > 1_024 {
        return Err("key exceeds 1024 bytes".into());
    }
    std::str::from_utf8(&rest[..end]).map(|value| value.to_string()).map_err(|_| "key is not UTF-8".into())
}

fn read_flex(data: &[u8], pos: usize, packed: u8, parent_width: usize, depth: u32) -> Result<Flex> {
    if depth > 8 {
        return Err("custom options nesting exceeds 8".into());
    }
    let kind = packed >> 2;
    let own = 1usize << (packed & 3);
    match kind {
        0 => Ok(Flex::Null),
        1 => Ok(Flex::Int(sign_extend(read_uint(data, pos, parent_width)?, parent_width))),
        2 => Ok(Flex::Uint(read_uint(data, pos, parent_width)?)),
        3 => Ok(Flex::Float(read_float(data, pos, parent_width)?)),
        4 => Ok(Flex::Str(read_cstr(data, pos)?)),
        5 => read_sized_string(data, pos, parent_width, own),
        6 => {
            let at = indirect(data, pos, parent_width)?;
            Ok(Flex::Int(sign_extend(read_uint(data, at, own)?, own)))
        }
        7 => {
            let at = indirect(data, pos, parent_width)?;
            Ok(Flex::Uint(read_uint(data, at, own)?))
        }
        8 => {
            let at = indirect(data, pos, parent_width)?;
            Ok(Flex::Float(read_float(data, at, own)?))
        }
        9 => read_map(data, pos, parent_width, own, depth),
        10 => read_vector(data, pos, parent_width, own, None, depth),
        11 => read_vector(data, pos, parent_width, own, Some(1), depth),
        12 => read_vector(data, pos, parent_width, own, Some(2), depth),
        13 => read_vector(data, pos, parent_width, own, Some(3), depth),
        14 => read_vector(data, pos, parent_width, own, Some(4), depth),
        25 => {
            let at = indirect(data, pos, parent_width)?;
            let len_at = at.checked_sub(own).ok_or("blob size is out of range")?;
            let len = usize::try_from(read_uint(data, len_at, own)?).map_err(|_| "blob length exceeds the addressable range")?;
            if at.checked_add(len).ok_or("blob extends outside custom options")? > data.len() {
                return Err("blob extends outside custom options".into());
            }
            Ok(Flex::Blob)
        }
        26 => {
            let value = read_uint(data, pos, parent_width)?;
            if value > 1 {
                return Err("boolean in custom options is not 0 or 1".into());
            }
            Ok(Flex::Bool(value == 1))
        }
        36 => read_vector(data, pos, parent_width, own, Some(26), depth),
        other => Err(format!("unsupported custom options type {other}")),
    }
}

fn read_sized_string(data: &[u8], pos: usize, parent_width: usize, own: usize) -> Result<Flex> {
    let at = indirect(data, pos, parent_width)?;
    let len_at = at.checked_sub(own).ok_or("string size is out of range")?;
    let len_u = read_uint(data, len_at, own)?;
    if len_u > MAX_NAME as u64 {
        return Err(format!("string in custom options exceeds {MAX_NAME} bytes"));
    }
    let len = len_u as usize;
    let end = at.checked_add(len).ok_or("string in custom options is truncated")?;
    let bytes = data.get(at..end).ok_or("string in custom options is truncated")?;
    let text = std::str::from_utf8(bytes).map_err(|_| "string in custom options is not UTF-8")?;
    Ok(Flex::Str(text.to_string()))
}

fn locate_vector(data: &[u8], pos: usize, parent_width: usize, elem_width: usize) -> Result<(usize, usize)> {
    let target = indirect(data, pos, parent_width)?;
    let size_at = target.checked_sub(elem_width).ok_or("vector size is out of range")?;
    let size_u = read_uint(data, size_at, elem_width)?;
    if size_u > MAX_ITEMS as u64 {
        return Err(format!("custom options vector length {size_u} exceeds {MAX_ITEMS}"));
    }
    let size = size_u as usize;
    let span = size.checked_mul(elem_width).ok_or("vector extent overflow")?;
    if target.checked_add(span).ok_or("vector extent overflow")? > data.len() {
        return Err("vector extends outside custom options".into());
    }
    Ok((target, size))
}

fn read_vector(data: &[u8], pos: usize, parent_width: usize, elem_width: usize, typed: Option<u8>, depth: u32) -> Result<Flex> {
    let (target, size) = locate_vector(data, pos, parent_width, elem_width)?;
    let mut items = Vec::with_capacity(size);
    for index in 0..size {
        let at = target.checked_add(index.checked_mul(elem_width).ok_or("vector index overflow")?).ok_or("vector index overflow")?;
        let packed = if let Some(kind) = typed {
            (kind << 2) | packed_width(elem_width)?
        } else {
            let type_at = target
                .checked_add(size.checked_mul(elem_width).ok_or("vector index overflow")?)
                .and_then(|base| base.checked_add(index))
                .ok_or("vector index overflow")?;
            *data.get(type_at).ok_or("custom options type byte is missing")?
        };
        let value = if typed == Some(4) {
            let offset = usize::try_from(read_uint(data, at, elem_width)?).map_err(|_| "key offset exceeds the addressable range")?;
            Flex::Str(read_cstr(data, at.checked_sub(offset).ok_or("key offset is out of range")?)?)
        } else if typed.is_some() {
            read_flex(data, at, packed, elem_width, depth + 1)?
        } else {
            read_flex(data, at, packed, elem_width, depth + 1)?
        };
        items.push(value);
    }
    Ok(Flex::List(items))
}

fn packed_width(width: usize) -> Result<u8> {
    match width {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        8 => Ok(3),
        other => Err(format!("value width {other} is not 1, 2, 4, or 8")),
    }
}

fn read_map(data: &[u8], pos: usize, parent_width: usize, elem_width: usize, depth: u32) -> Result<Flex> {
    let (target, size) = locate_vector(data, pos, parent_width, elem_width)?;
    let width_at = target.checked_sub(elem_width + 1).ok_or("key width is out of range")?;
    let keys_width = data.get(width_at).copied().ok_or("key width is outside custom options")? as usize;
    if !matches!(keys_width, 1 | 2 | 4 | 8) {
        return Err(format!("custom options key width {keys_width} is not 1, 2, 4, or 8"));
    }
    let keys_bytes = size.checked_mul(keys_width).ok_or("key table overflow")?;
    let keys_start = width_at.checked_sub(keys_bytes).ok_or("key table is out of range")?;
    let mut entries = Vec::with_capacity(size);
    for index in 0..size {
        let slot = keys_start.checked_add(index.checked_mul(keys_width).ok_or("key index overflow")?).ok_or("key index overflow")?;
        let offset = usize::try_from(read_uint(data, slot, keys_width)?).map_err(|_| "key offset exceeds the addressable range")?;
        let key = read_cstr(data, slot.checked_sub(offset).ok_or("key offset is out of range")?)?;
        let type_at = target
            .checked_add(size.checked_mul(elem_width).ok_or("map index overflow")?)
            .and_then(|base| base.checked_add(index))
            .ok_or("map index overflow")?;
        let packed = *data.get(type_at).ok_or("map value type is missing")?;
        let value_at = target.checked_add(index.checked_mul(elem_width).ok_or("map index overflow")?).ok_or("map index overflow")?;
        let value = read_flex(data, value_at, packed, elem_width, depth + 1)?;
        entries.push((key, value));
    }
    Ok(Flex::Map(entries))
}

fn walk_flex(value: &Flex, path: &str, source: &str, model: &mut Model) -> Result<bool> {
    match value {
        Flex::Blob => Ok(true),
        Flex::Map(entries) => {
            let mut blob = false;
            for (key, child) in entries {
                let next = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                if is_threshold_key(key) {
                    match child {
                        Flex::List(items) if items.len() > 1 => {
                            let mut decoded = Vec::new();
                            for item in items {
                                check_work()?;
                                if let Some((_, number)) = flex_scalar(item)? {
                                    if decoded.len() < MAX_TERMS {
                                        decoded.push(number);
                                    }
                                }
                            }
                            if decoded.len() != items.len() || items.len() > MAX_TERMS {
                                model.threshold_coverage = "partial";
                                model.limitations.push(format!("{source} {key} retained {} of {} threshold values", decoded.len(), items.len()));
                            }
                            note_number_list(model, &format!("{source}:{next}"), key, &decoded, "array")?;
                        }
                        Flex::Map(_) => {}
                        Flex::Str(text) => note_threshold_text(model, source, &next, text)?,
                        other => {
                            if let Some((kind, number)) = flex_scalar(other)? {
                                add_threshold(model, format!("{source}:{next}"), key.clone(), number, kind)?;
                            } else {
                                model.threshold_coverage = "partial";
                                model.limitations.push(format!("{source} {key} is a threshold whose value was not decoded"));
                            }
                        }
                    }
                }
                if is_label_key(key) {
                    if let Some(terms) = flex_strings(child) {
                        add_words(model, format!("{source}:{next}"), terms)?;
                    }
                }
                blob |= walk_flex(child, &next, source, model)?;
            }
            Ok(blob)
        }
        Flex::List(items) => {
            let mut blob = false;
            for (index, child) in items.iter().enumerate() {
                blob |= walk_flex(child, &format!("{path}[{index}]"), source, model)?;
            }
            Ok(blob)
        }
        _ => Ok(false),
    }
}

fn flex_scalar(value: &Flex) -> Result<Option<(&'static str, Json)>> {
    match value {
        Flex::Int(number) => Ok(Some(("int", Num(number.to_string())))),
        Flex::Uint(number) => Ok(Some(("int", Num(number.to_string())))),
        Flex::Float(number) => Ok(Some(("float", json_float(*number)?))),
        Flex::Bool(flag) => Ok(Some(("bool", Bool(*flag)))),
        Flex::List(items) if items.len() == 1 => flex_scalar(&items[0]),
        _ => Ok(None),
    }
}

fn flex_strings(value: &Flex) -> Option<Vec<String>> {
    match value {
        Flex::List(items) if !items.is_empty() && items.iter().all(|item| matches!(item, Flex::Str(_))) => {
            Some(items.iter().filter_map(|item| match item { Flex::Str(text) => Some(text.clone()), _ => None }).collect())
        }
        _ => None,
    }
}

fn onnx_type_name(code: i32) -> String {
    const NAMES: &[&str] = &[
        "UNDEFINED", "FLOAT", "UINT8", "INT8", "UINT16", "INT16", "INT32", "INT64", "STRING", "BOOL",
        "FLOAT16", "DOUBLE", "UINT32", "UINT64", "COMPLEX64", "COMPLEX128", "BFLOAT16",
        "FLOAT8E4M3FN", "FLOAT8E4M3FNUZ", "FLOAT8E5M2", "FLOAT8E5M2FNUZ", "UINT4", "INT4",
        "FLOAT4E2M1", "FLOAT8E8M0", "UINT2", "INT2", "FLOAT6E2M3", "FLOAT6E3M2",
    ];
    if code >= 0 {
        if let Some(name) = NAMES.get(code as usize) {
            return (*name).to_string();
        }
    }
    format!("type_{code}")
}

fn onnx_width(code: i32) -> Option<u64> {
    Some(match code {
        1 | 6 | 12 => 4,
        10 | 16 | 4 | 5 => 2,
        2 | 3 | 9 | 17 | 18 | 19 | 20 | 24 => 1,
        7 | 11 | 13 | 14 => 8,
        15 => 16,
        _ => return None,
    })
}

fn onnx_packed_bits(code: i32) -> Option<u64> {
    Some(match code {
        21 | 22 | 23 => 4,
        25 | 26 => 2,
        27 | 28 => 6,
        _ => return None,
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    i: usize,
    base: usize,
    depth: u32,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, i: 0, base: 0, depth: 0 }
    }
    fn nest(&self, start: usize, len: usize) -> Result<Cursor<'a>> {
        if self.depth >= MAX_DEPTH {
            return Err("protobuf nesting exceeds 32".into());
        }
        let end = start.checked_add(len).ok_or("protobuf length overflow")?;
        let base = self.base.checked_add(start).ok_or("protobuf offset overflow")?;
        Ok(Cursor { data: self.data.get(start..end).ok_or("protobuf length exceeds its message")?, i: 0, base, depth: self.depth + 1 })
    }
    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.data.get(self.i).ok_or("truncated protobuf varint")?;
            self.i += 1;
            if shift == 63 {
                if byte & 0x80 != 0 {
                    return Err("protobuf varint is longer than 64 bits".into());
                }
                if byte > 1 {
                    return Err("protobuf varint exceeds 64 bits".into());
                }
            }
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("protobuf varint is longer than 64 bits".into())
    }
    fn tag(&mut self) -> Result<Option<(u32, u32)>> {
        if self.i >= self.data.len() {
            return Ok(None);
        }
        let raw = self.varint()?;
        let field = raw >> 3;
        let wire = (raw & 7) as u32;
        if field == 0 {
            return Err("protobuf field number is 0".into());
        }
        if field > 536_870_911 {
            return Err(format!("protobuf field number {field} exceeds 536870911"));
        }
        Ok(Some((field as u32, wire)))
    }
    fn skip(&mut self, wire: u32) -> Result<()> {
        match wire {
            0 => {
                self.varint()?;
                Ok(())
            }
            1 => self.advance(8),
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| "protobuf length exceeds the addressable range")?;
                self.advance(len)
            }
            5 => self.advance(4),
            other => Err(format!("unsupported protobuf wire type {other}")),
        }
    }
    fn advance(&mut self, len: usize) -> Result<()> {
        let end = self.i.checked_add(len).ok_or("protobuf length overflow")?;
        if end > self.data.len() {
            return Err("protobuf length exceeds its message".into());
        }
        self.i = end;
        Ok(())
    }
    fn delimited(&mut self) -> Result<(usize, usize, usize)> {
        let len = usize::try_from(self.varint()?).map_err(|_| "protobuf length exceeds the addressable range")?;
        let start = self.i;
        let abs = self.base.checked_add(self.i).ok_or("protobuf offset overflow")?;
        self.advance(len)?;
        Ok((abs, start, len))
    }
    fn text(&mut self) -> Result<(String, usize, usize)> {
        let (abs, start, len) = self.delimited()?;
        if len > MAX_NAME {
            return Err(format!("protobuf string length {len} exceeds {MAX_NAME}"));
        }
        let bytes = &self.data[start..start + len];
        let text = std::str::from_utf8(bytes).map_err(|_| "protobuf string is not UTF-8")?;
        Ok((text.to_string(), abs, len))
    }
    fn fixed32(&mut self) -> Result<(usize, [u8; 4])> {
        let abs = self.base.checked_add(self.i).ok_or("protobuf offset overflow")?;
        let bytes = self.data.get(self.i..self.i + 4).ok_or("truncated fixed32")?;
        let mut block = [0u8; 4];
        block.copy_from_slice(bytes);
        self.i += 4;
        Ok((abs, block))
    }
}

fn parse_onnx(data: &[u8]) -> Result<Model> {
    let mut cursor = Cursor::new(data);
    let mut model = empty_model("onnx");
    let mut saw_version = false;
    let mut saw_graph = false;
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 0, field)?;
                let version = cursor.varint()?;
                if !(1..=20).contains(&version) {
                    return Err(format!("protobuf model ir_version {version} is outside 1..=20"));
                }
                model.version = Some(version);
                saw_version = true;
            }
            2 => meta_string(&mut cursor, &mut model, wire, "producer_name")?,
            3 => meta_string(&mut cursor, &mut model, wire, "producer_version")?,
            4 => meta_string(&mut cursor, &mut model, wire, "domain")?,
            5 => {
                expect_wire(wire, 0, field)?;
                let version = cursor.varint()?;
                add_meta(&mut model, "model.version", "INT", Num(version.to_string()), cursor.base as u64, 0)?;
            }
            6 => meta_string(&mut cursor, &mut model, wire, "doc_string")?,
            7 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_onnx_graph(&mut nested, &mut model, "graph")?;
                saw_graph = true;
            }
            8 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_opset(&mut nested, &mut model, abs)?;
            }
            14 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_entry(&mut nested, &mut model, abs)?;
            }
            20 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_training_info(&mut nested, &mut model)?;
            }
            25 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_function(&mut nested, &mut model, abs)?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if cursor.i != cursor.data.len() {
        return Err("protobuf model was not fully consumed".into());
    }
    if !saw_version || !saw_graph {
        return Err("protobuf model is missing ir_version or graph".into());
    }
    if model.graphs.is_empty() {
        return Err("protobuf model graph is missing".into());
    }
    Ok(model)
}

fn expect_wire(wire: u32, expected: u32, field: u32) -> Result<()> {
    if wire != expected {
        return Err(format!("protobuf field {field} has wire type {wire}"));
    }
    Ok(())
}

fn meta_string(cursor: &mut Cursor, model: &mut Model, wire: u32, key: &str) -> Result<()> {
    expect_wire(wire, 2, 0)?;
    let (text, abs, len) = cursor.text()?;
    if text.chars().count() > 4_096 {
        add_meta(model, key, "STRING", s(&text.chars().take(4_096).collect::<String>()), abs as u64, len as u64)?;
        model.metadata.last_mut().unwrap().preview_complete = false;
        return Ok(());
    }
    add_meta(model, key, "STRING", s(&text), abs as u64, len as u64)
}

fn parse_opset(cursor: &mut Cursor, model: &mut Model, abs: usize) -> Result<()> {
    let mut domain = String::new();
    let mut version = None;
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                domain = cursor.text()?.0;
            }
            2 => {
                expect_wire(wire, 0, field)?;
                version = Some(cursor.varint()?);
            }
            _ => cursor.skip(wire)?,
        }
    }
    let version = version.ok_or("opset is missing a version")?;
    let key = if domain.is_empty() { "opset".to_string() } else { format!("opset.{domain}") };
    add_meta(model, &key, "INT", Num(version.to_string()), abs as u64, 0)
}

fn parse_training_info(cursor: &mut Cursor, model: &mut Model) -> Result<()> {
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 | 2 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                let fallback = if field == 1 { "training.initialization" } else { "training.algorithm" };
                parse_onnx_graph(&mut nested, model, fallback)?;
            }
            3 | 4 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                let source = if field == 3 { "training.initialization_binding" } else { "training.update_binding" };
                parse_string_prop(&mut nested, model, source, abs)?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    Ok(())
}

fn parse_function(cursor: &mut Cursor, model: &mut Model, abs: usize) -> Result<()> {
    let graph_index = model.graphs.len();
    push_item(&mut model.graphs, Graph { name: String::new(), inputs: Vec::new(), outputs: Vec::new(), ops: 0, tensors: 0 }, "graphs")?;
    let mut name = String::new();
    let mut domain = String::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut pending_nodes = Vec::new();
    let mut attributes = Vec::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                name = cursor.text()?.0;
            }
            4 => {
                expect_wire(wire, 2, field)?;
                push_item(&mut inputs, s(&cursor.text()?.0), "function inputs")?;
            }
            5 => {
                expect_wire(wire, 2, field)?;
                push_item(&mut outputs, s(&cursor.text()?.0), "function outputs")?;
            }
            7 => {
                expect_wire(wire, 2, field)?;
                let (node_abs, start, len) = cursor.delimited()?;
                push_item(&mut pending_nodes, (node_abs, start, len), "function nodes")?;
            }
            8 => {
                expect_wire(wire, 2, field)?;
                let (text, text_abs, len) = cursor.text()?;
                if !text.is_empty() {
                    add_meta(model, &format!("function.{graph_index}.doc_string"), "STRING", s(&text), text_abs as u64, len as u64)?;
                }
            }
            9 => {
                expect_wire(wire, 2, field)?;
                let (opset_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                let mut op_domain = String::new();
                let mut version = None;
                while let Some((inner, inner_wire)) = nested.tag()? {
                    check_work()?;
                    match inner {
                        1 => {
                            expect_wire(inner_wire, 2, inner)?;
                            op_domain = nested.text()?.0;
                        }
                        2 => {
                            expect_wire(inner_wire, 0, inner)?;
                            version = Some(nested.varint()?);
                        }
                        _ => nested.skip(inner_wire)?,
                    }
                }
                let version = version.ok_or("opset is missing a version")?;
                let key = if op_domain.is_empty() {
                    format!("function.{graph_index}.opset")
                } else {
                    format!("function.{graph_index}.opset.{op_domain}")
                };
                add_meta(model, &key, "INT", Num(version.to_string()), opset_abs as u64, 0)?;
            }
            10 => {
                expect_wire(wire, 2, field)?;
                domain = cursor.text()?.0;
            }
            11 => {
                expect_wire(wire, 2, field)?;
                let (attr_abs, start, len) = cursor.delimited()?;
                push_item(&mut attributes, (attr_abs, start, len), "function attributes")?;
            }
            14 => {
                expect_wire(wire, 2, field)?;
                let (prop_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_string_prop(&mut nested, model, &format!("function.{graph_index}"), prop_abs)?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if name.is_empty() {
        return Err("function is missing a name".into());
    }
    let shown = if domain.is_empty() { name } else { format!("{domain}/{name}") };
    let mut index_of = BTreeMap::new();
    let mut local_tensors = 0usize;
    for (local_op, (node_abs, start, len)) in pending_nodes.iter().enumerate() {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        parse_node(&mut nested, model, &mut index_of, graph_index, *node_abs, &mut local_tensors, local_op)?;
    }
    for (attr_abs, start, len) in &attributes {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        parse_attribute(&mut nested, model, graph_index, &shown, *attr_abs)?;
    }
    model.graphs[graph_index] = Graph {
        name: shown,
        inputs,
        outputs,
        ops: pending_nodes.len(),
        tensors: local_tensors,
    };
    let _ = abs;
    Ok(())
}

fn parse_string_prop(cursor: &mut Cursor, model: &mut Model, source: &str, abs: usize) -> Result<()> {
    let mut key = String::new();
    let mut value = String::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                key = cursor.text()?.0;
            }
            2 => {
                expect_wire(wire, 2, field)?;
                value = cursor.text()?.0;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if key.is_empty() {
        return Err("metadata entry is missing a key".into());
    }
    if is_threshold_key(&key) {
        note_threshold_text(model, source, &key, &value)?;
    }
    if is_label_key(&key) {
        if let TermList::Yes(terms) = text_terms(value.as_bytes()) {
            add_words(model, format!("{source}:{key}"), terms)?;
        }
    }
    add_meta(model, &format!("{source}.{key}"), "STRING", s(&value), abs as u64, value.len() as u64)
}

fn parse_entry(cursor: &mut Cursor, model: &mut Model, abs: usize) -> Result<()> {
    let mut key = String::new();
    let mut value = String::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                key = cursor.text()?.0;
            }
            2 => {
                expect_wire(wire, 2, field)?;
                value = cursor.text()?.0;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if key.is_empty() {
        return Err("metadata entry is missing a key".into());
    }
    if is_threshold_key(&key) {
        note_threshold_text(model, "metadata", &key, &value)?;
    }
    if let TermList::Yes(terms) = text_terms(value.as_bytes()) {
        if is_label_key(&key) {
            add_words(model, format!("metadata:{key}"), terms)?;
        }
    }
    add_meta(model, &key, "STRING", s(&value), abs as u64, value.len() as u64)
}

fn parse_number(text: &str) -> Option<Json> {
    if text.is_empty() || text.len() > 4_096 {
        return None;
    }
    if let Some(canonical) = canonical_integer(text) {
        return Some(Num(canonical));
    }
    if !text.bytes().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
        return None;
    }
    let value: f64 = text.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    let rendered = format!("{value}");
    json_number_text(&rendered).then(|| Num(rendered))
}

fn canonical_integer(text: &str) -> Option<String> {
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let trimmed = digits.trim_start_matches('0');
    let body = if trimmed.is_empty() { "0" } else { trimmed };
    if negative && body != "0" {
        Some(format!("-{body}"))
    } else {
        Some(body.to_string())
    }
}

fn json_number_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut index = 0;
    if bytes[index] == b'-' {
        index += 1;
    }
    if index >= bytes.len() || bytes[index] == b'+' {
        return false;
    }
    if bytes[index] == b'0' {
        index += 1;
    } else if bytes[index].is_ascii_digit() {
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    } else {
        return false;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            index += 1;
        }
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    index == bytes.len()
}

fn parse_onnx_graph(cursor: &mut Cursor, model: &mut Model, fallback: &str) -> Result<()> {
    let graph_index = model.graphs.len();
    push_item(&mut model.graphs, Graph { name: String::new(), inputs: Vec::new(), outputs: Vec::new(), ops: 0, tensors: 0 }, "graphs")?;
    let mut name = String::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut pending_nodes = Vec::new();
    let mut pending_initializers = Vec::new();
    let mut pending_values = Vec::new();
    let mut pending_sparse = Vec::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                push_item(&mut pending_nodes, (abs, start, len), "graph nodes")?;
            }
            2 => {
                expect_wire(wire, 2, field)?;
                name = cursor.text()?.0;
            }
            5 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                push_item(&mut pending_initializers, (abs, start, len), "initializers")?;
            }
            10 => {
                expect_wire(wire, 2, field)?;
                let (text, abs, len) = cursor.text()?;
                add_meta(model, &format!("graph.{graph_index}.doc_string"), "STRING", s(&text), abs as u64, len as u64)?;
            }
            11 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                push_item(&mut inputs, (abs, start, len), "graph inputs")?;
            }
            12 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                push_item(&mut outputs, (abs, start, len), "graph outputs")?;
            }
            13 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                push_item(&mut pending_values, (abs, start, len), "value infos")?;
            }
            15 => {
                expect_wire(wire, 2, field)?;
                let (abs, start, len) = cursor.delimited()?;
                push_item(&mut pending_sparse, (abs, start, len), "sparse initializers")?;
            }
            16 => {
                expect_wire(wire, 2, field)?;
                let (prop_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_string_prop(&mut nested, model, &format!("graph.{graph_index}.metadata"), prop_abs)?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    let graph_name = if name.is_empty() { fallback.to_string() } else { name };
    let mut index_of: BTreeMap<String, usize> = BTreeMap::new();
    let mut local_tensors = 0usize;
    let mut input_json = Vec::new();
    for (abs, start, len) in &inputs {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        let tensor = parse_value_info(&mut nested, model, graph_index, *abs, true, false)?;
        input_json.push(s(&tensor.name));
        upsert_tensor(model, &mut index_of, graph_index, tensor, &mut local_tensors)?;
    }
    let mut output_json = Vec::new();
    for (abs, start, len) in &outputs {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        let tensor = parse_value_info(&mut nested, model, graph_index, *abs, false, true)?;
        output_json.push(s(&tensor.name));
        upsert_tensor(model, &mut index_of, graph_index, tensor, &mut local_tensors)?;
    }
    for (abs, start, len) in &pending_values {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        let mut tensor = parse_value_info(&mut nested, model, graph_index, *abs, false, false)?;
        tensor.is_value = true;
        upsert_tensor(model, &mut index_of, graph_index, tensor, &mut local_tensors)?;
    }
    for (abs, start, len) in &pending_initializers {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        let tensor = parse_initializer(&mut nested, model, graph_index, *abs, true)?;
        upsert_tensor(model, &mut index_of, graph_index, tensor, &mut local_tensors)?;
    }
    for (abs, start, len) in &pending_sparse {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        parse_sparse(&mut nested, model, &mut index_of, graph_index, *abs, &mut local_tensors)?;
    }
    for (local_op, (abs, start, len)) in pending_nodes.iter().enumerate() {
        check_work()?;
        let mut nested = cursor.nest(*start, *len)?;
        parse_node(&mut nested, model, &mut index_of, graph_index, *abs, &mut local_tensors, local_op)?;
    }
    model.graphs[graph_index] = Graph {
        name: graph_name,
        inputs: input_json,
        outputs: output_json,
        ops: pending_nodes.len(),
        tensors: local_tensors,
    };
    Ok(())
}

fn upsert_tensor(model: &mut Model, index_of: &mut BTreeMap<String, usize>, graph: usize, tensor: Tensor, local_tensors: &mut usize) -> Result<()> {
    check_work()?;
    let key = if tensor.name.is_empty() {
        format!("{graph}:#unnamed:{}", tensor.source_offset)
    } else {
        format!("{graph}:{}", tensor.name)
    };
    if let Some(index) = index_of.get(&key).copied() {
        merge_tensor(&mut model.tensors[index], tensor);
        Ok(())
    } else {
        let mut tensor = tensor;
        tensor.graph_index = *local_tensors;
        *local_tensors += 1;
        index_of.insert(key, model.tensors.len());
        push_item(&mut model.tensors, tensor, "tensors")
    }
}

fn merge_tensor(dst: &mut Tensor, src: Tensor) {
    if dst.shape.is_none() {
        dst.shape = src.shape;
        dst.elements = src.elements;
    }
    if dst.type_id.is_none() && src.type_id.is_some() {
        dst.type_id = src.type_id;
        dst.type_name = src.type_name;
    }
    if dst.byte_length.is_none() && src.byte_length.is_some() {
        dst.byte_length = src.byte_length;
        dst.byte_length_state = src.byte_length_state;
        dst.storage_validation = src.storage_validation;
        dst.file_offset = src.file_offset;
        dst.data_offset = src.data_offset;
    }
    dst.is_input |= src.is_input;
    dst.is_output |= src.is_output;
    dst.is_initializer |= src.is_initializer;
    dst.is_value |= src.is_value;
    if src.values_external {
        dst.values_external = true;
        if dst.external_detail.is_none() {
            dst.external_detail = src.external_detail;
        }
        dst.file_offset = None;
        dst.data_offset = None;
        dst.byte_length = src.byte_length;
        dst.byte_length_state = src.byte_length_state;
        dst.storage_validation = src.storage_validation;
    }
}

fn blank_tensor(graph: usize, name: String, source_offset: u64) -> Tensor {
    Tensor {
        graph,
        graph_index: 0,
        name,
        type_name: "unknown".into(),
        type_id: None,
        shape: None,
        data_offset: None,
        file_offset: None,
        byte_length: None,
        elements: None,
        byte_length_state: "unknown",
        storage_validation: "unknown",
        source_offset,
        source_length: 0,
        is_input: false,
        is_output: false,
        is_initializer: false,
        is_value: false,
        quantization: None,
        buffer_index: None,
        values_external: false,
        external_detail: None,
    }
}

fn parse_value_info(cursor: &mut Cursor, model: &mut Model, graph: usize, abs: usize, input: bool, output: bool) -> Result<Tensor> {
    let mut name = String::new();
    let mut type_id = None;
    let mut shape = None;
    let mut props = Vec::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                name = cursor.text()?.0;
            }
            2 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                let parsed = parse_type_proto(&mut nested)?;
                type_id = parsed.0;
                shape = parsed.1;
            }
            4 => {
                expect_wire(wire, 2, field)?;
                let (prop_abs, start, len) = cursor.delimited()?;
                push_item(&mut props, (prop_abs, start, len), "metadata entries")?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if name.is_empty() {
        return Err("value info is missing a name".into());
    }
    for (prop_abs, start, len) in props {
        let mut nested = cursor.nest(start, len)?;
        parse_string_prop(&mut nested, model, &format!("graph.{graph}.value.{name}"), prop_abs)?;
    }
    let mut tensor = blank_tensor(graph, name, abs as u64);
    if let Some(type_id) = type_id {
        tensor.type_id = Some(type_id as i64);
        tensor.type_name = onnx_type_name(type_id);
    }
    tensor.shape = shape;
    tensor.elements = elements_of(&tensor.shape);
    tensor.is_input = input;
    tensor.is_output = output;
    Ok(tensor)
}

fn parse_type_proto(cursor: &mut Cursor) -> Result<(Option<i32>, Option<Vec<String>>)> {
    let mut found = None;
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                found = Some(parse_tensor_type(&mut nested)?);
            }
            _ => cursor.skip(wire)?,
        }
    }
    Ok(found.unwrap_or((None, None)))
}

fn parse_tensor_type(cursor: &mut Cursor) -> Result<(Option<i32>, Option<Vec<String>>)> {
    let mut type_id = None;
    let mut shape = None;
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 0, field)?;
                type_id = Some(cursor.varint()? as i32);
            }
            2 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                shape = Some(parse_shape(&mut nested)?);
            }
            _ => cursor.skip(wire)?,
        }
    }
    Ok((type_id, shape))
}

fn parse_shape(cursor: &mut Cursor) -> Result<Vec<String>> {
    let mut dims = Vec::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                push_item(&mut dims, parse_dim(&mut nested)?, "shape dimensions")?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    Ok(dims)
}

fn parse_dim(cursor: &mut Cursor) -> Result<String> {
    let mut value = None;
    let mut param = None;
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 0, field)?;
                value = Some(cursor.varint()? as i64);
            }
            2 => {
                expect_wire(wire, 2, field)?;
                param = Some(cursor.text()?.0);
            }
            _ => cursor.skip(wire)?,
        }
    }
    if let Some(text) = param {
        return Ok(text);
    }
    if let Some(value) = value {
        return Ok(value.to_string());
    }
    Ok("?".into())
}

struct TensorPayload {
    ranges: Vec<(usize, usize)>,
    bytes: Vec<u8>,
    stored_len: u64,
    kind: PayloadKind,
}

enum PayloadKind {
    None,
    Raw,
    Floats,
    Doubles,
    Int32s,
    Int64s,
    Strings(Vec<String>),
}

fn parse_initializer(cursor: &mut Cursor, model: &mut Model, graph: usize, abs: usize, require_name: bool) -> Result<Tensor> {
    let mut name = String::new();
    let mut dims = Vec::new();
    let mut type_id = None;
    let mut external = Vec::new();
    let mut props = Vec::new();
    let mut data_location = 0u64;
    let mut payload = TensorPayload { ranges: Vec::new(), bytes: Vec::new(), stored_len: 0, kind: PayloadKind::None };
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => read_packed_ints(cursor, wire, &mut dims)?,
            2 => {
                expect_wire(wire, 0, field)?;
                type_id = Some(cursor.varint()? as i32);
            }
            4 | 10 => {
                let kind = if field == 4 { PayloadKind::Floats } else { PayloadKind::Doubles };
                read_numeric_payload(cursor, wire, &mut payload, kind)?;
            }
            5 | 7 | 11 => {
                let kind = if field == 5 { PayloadKind::Int32s } else { PayloadKind::Int64s };
                read_integer_payload(cursor, wire, &mut payload, kind)?;
            }
            6 => {
                expect_wire(wire, 2, field)?;
                let (text, abs, len) = cursor.text()?;
                let end = abs.checked_add(len).ok_or("string data offset overflow")?;
                payload.ranges.push((abs, end));
                if let PayloadKind::Strings(terms) = &mut payload.kind {
                    if terms.len() >= MAX_ITEMS {
                        return Err(format!("string data exceeds {MAX_ITEMS}"));
                    }
                    terms.push(text);
                } else {
                    payload.bytes.clear();
                    payload.kind = PayloadKind::Strings(vec![text]);
                }
                if let PayloadKind::Strings(terms) = &payload.kind {
                    payload.stored_len = terms.iter().try_fold(0u64, |total, term| total.checked_add(term.len() as u64)).ok_or("string data length overflow")?;
                }
            }
            13 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                push_item(&mut external, parse_string_pair(&mut nested)?, "external data entries")?;
            }
            14 => {
                expect_wire(wire, 0, field)?;
                data_location = cursor.varint()?;
            }
            8 => {
                expect_wire(wire, 2, field)?;
                name = cursor.text()?.0;
            }
            9 => {
                expect_wire(wire, 2, field)?;
                let (start_abs, start, len) = cursor.delimited()?;
                let end = start_abs.checked_add(len).ok_or("raw data offset overflow")?;
                if !matches!(payload.kind, PayloadKind::None | PayloadKind::Raw) {
                    return Err("tensor initializer mixes raw and numeric data fields".into());
                }
                payload.ranges.clear();
                if end > start_abs {
                    payload.ranges.push((start_abs, end));
                }
                payload.stored_len = len as u64;
                payload.bytes = if len <= MAX_VALUE_COPY {
                    cursor.data[start..start + len].to_vec()
                } else {
                    Vec::new()
                };
                payload.kind = PayloadKind::Raw;
            }
            16 => {
                expect_wire(wire, 2, field)?;
                let (prop_abs, start, len) = cursor.delimited()?;
                push_item(&mut props, (prop_abs, start, len), "metadata entries")?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if require_name && name.is_empty() {
        return Err("initializer is missing a name".into());
    }
    for (prop_abs, start, len) in props {
        let mut nested = cursor.nest(start, len)?;
        parse_string_prop(&mut nested, model, &format!("initializer.{name}"), prop_abs)?;
    }
    let mut tensor = blank_tensor(graph, name.clone(), abs as u64);
    let type_id = type_id.unwrap_or(0);
    tensor.type_id = Some(type_id as i64);
    tensor.type_name = onnx_type_name(type_id);
    tensor.shape = Some(dims.iter().map(|dim| dim.to_string()).collect());
    tensor.elements = elements_of(&tensor.shape);
    tensor.is_initializer = true;
    let outside = data_location == 1 || !external.is_empty();
    if outside {
        model.external_payload = true;
        let location = external.iter().find(|(key, _)| key == "location").map(|(_, value)| value.as_str());
        let note = match location {
            Some(path) => format!("initializer {name} stores weights externally at {path}; those bytes were not read"),
            None => format!("initializer {name} stores weights externally; those bytes were not read"),
        };
        model.limitations.push(note);
        if is_threshold_key(&name) {
            model.threshold_coverage = "partial";
            model.limitations.push(format!("initializer {name} is an external threshold; its value was not read"));
        }
        if is_label_key(&name) || type_id == 8 {
            model.keyword_coverage = "partial";
            model.limitations.push(format!("initializer {name} stores terms externally; those bytes were not read"));
        }
    }
    apply_payload(model, &mut tensor, &payload, type_id, !outside)?;
    if is_label_key(&name) || matches!(payload.kind, PayloadKind::Strings(_)) {
        if let PayloadKind::Strings(terms) = &payload.kind {
            if terms.len() >= 2 || is_label_key(&name) {
                add_words(model, format!("initializer:{name}"), terms.clone())?;
            }
        } else if let TermList::Yes(terms) = text_terms(&payload.bytes) {
            if is_label_key(&name) {
                add_words(model, format!("initializer:{name}"), terms)?;
            }
        }
    }
    if !outside && is_threshold_key(&name) {
        note_initializer_threshold(model, &name, type_id, tensor.elements, &payload)?;
    }
    Ok(tensor)
}

fn note_initializer_threshold(model: &mut Model, name: &str, type_id: i32, elements: Option<u128>, payload: &TensorPayload) -> Result<()> {
    if elements == Some(1) {
        if let Some((kind, value)) = payload_scalar(type_id, payload) {
            add_threshold(model, format!("initializer:{name}"), name.to_string(), value, kind)?;
            return Ok(());
        }
    }
    if elements == Some(0) {
        return Ok(());
    }
    if let Some(values) = payload_numbers(type_id, payload) {
        let retained = values.len() as u128;
        if elements.map(|count| count > retained || count > MAX_TERMS as u128).unwrap_or(false) || payload.stored_len > payload.bytes.len() as u64 {
            model.threshold_coverage = "partial";
            model.limitations.push(format!("initializer {name} retained {} threshold values", values.len()));
        }
        let kind = if matches!(type_id, 1 | 10 | 11 | 16) { "float" } else { "int" };
        note_number_list(model, &format!("initializer:{name}"), name, &values, kind)?;
        if values.is_empty() {
            model.threshold_coverage = "partial";
            model.limitations.push(format!("initializer {name} is a threshold whose values were not decoded"));
        }
        return Ok(());
    }
    model.threshold_coverage = "partial";
    model.limitations.push(format!("initializer {name} is a threshold whose values were not decoded"));
    Ok(())
}

fn read_packed_ints(cursor: &mut Cursor, wire: u32, dims: &mut Vec<i64>) -> Result<()> {
    match wire {
        0 => push_item(dims, cursor.varint()? as i64, "shape dimensions"),
        2 => {
            let (_abs, start, len) = cursor.delimited()?;
            let mut nested = cursor.nest(start, len)?;
            while nested.i < nested.data.len() {
                check_work()?;
                push_item(dims, nested.varint()? as i64, "shape dimensions")?;
            }
            Ok(())
        }
        other => Err(format!("protobuf field 1 has wire type {other}")),
    }
}

fn parse_string_pair(cursor: &mut Cursor) -> Result<(String, String)> {
    let mut key = String::new();
    let mut value = String::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                key = cursor.text()?.0;
            }
            2 => {
                expect_wire(wire, 2, field)?;
                value = cursor.text()?.0;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if key.is_empty() {
        return Err("external data entry is missing a key".into());
    }
    Ok((key, value))
}

fn parse_sparse(cursor: &mut Cursor, model: &mut Model, index_of: &mut BTreeMap<String, usize>, graph: usize, abs: usize, local_tensors: &mut usize) -> Result<()> {
    let mut values = None;
    let mut indices = None;
    let mut dims = Vec::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 | 2 => {
                expect_wire(wire, 2, field)?;
                let (inner, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                let tensor = parse_initializer(&mut nested, model, graph, inner, field == 1)?;
                if field == 1 {
                    values = Some(tensor);
                } else {
                    indices = Some(tensor);
                }
            }
            3 => read_packed_ints(cursor, wire, &mut dims)?,
            _ => cursor.skip(wire)?,
        }
    }
    let values = values.ok_or("sparse initializer is missing values")?;
    let indices = indices.ok_or("sparse initializer is missing indices")?;
    if !dims.is_empty() {
        let shown = dims.iter().map(|dim| dim.to_string()).collect::<Vec<_>>().join("x");
        model.limitations.push(format!("sparse initializer {} at byte {abs} has logical shape {shown}", values.name));
    }
    upsert_tensor(model, index_of, graph, values, local_tensors)?;
    upsert_tensor(model, index_of, graph, indices, local_tensors)
}

fn expand_packed_varints(bytes: &[u8], width: usize) -> Result<Vec<u8>> {
    let mut cursor = Cursor::new(bytes);
    let mut out = Vec::new();
    while cursor.i < cursor.data.len() {
        check_work()?;
        if out.len() / width >= MAX_ITEMS {
            return Err(format!("numeric values exceed {MAX_ITEMS}"));
        }
        let value = cursor.varint()?;
        match width {
            4 => out.extend_from_slice(&(value as i32).to_le_bytes()),
            8 => out.extend_from_slice(&value.to_le_bytes()),
            _ => return Err("unsupported packed integer width".into()),
        }
    }
    Ok(out)
}

fn read_integer_payload(cursor: &mut Cursor, wire: u32, payload: &mut TensorPayload, kind: PayloadKind) -> Result<()> {
    let width = match &kind {
        PayloadKind::Int32s => 4,
        PayloadKind::Int64s => 8,
        _ => return Err("integer payload kind is not an integer".into()),
    };
    let (start, end, bytes) = match wire {
        2 => {
            let (abs, at, len) = cursor.delimited()?;
            let end = abs.checked_add(len).ok_or("numeric payload offset overflow")?;
            let decoded = expand_packed_varints(&cursor.data[at..at + len], width)?;
            (abs, end, decoded)
        }
        0 => {
            let abs = cursor.base.checked_add(cursor.i).ok_or("numeric payload offset overflow")?;
            let value = cursor.varint()?;
            let end = cursor.base.checked_add(cursor.i).ok_or("numeric payload offset overflow")?;
            let bytes = if width == 4 { (value as i32).to_le_bytes().to_vec() } else { value.to_le_bytes().to_vec() };
            (abs, end, bytes)
        }
        other => return Err(format!("numeric tensor payload has wire type {other}")),
    };
    append_numeric_bytes(payload, start, end, &bytes, bytes.len() as u64, kind)
}

fn read_numeric_payload(cursor: &mut Cursor, wire: u32, payload: &mut TensorPayload, kind: PayloadKind) -> Result<()> {
    let (start, end, stored, bytes) = match wire {
        2 => {
            let (abs, at, len) = cursor.delimited()?;
            let end = abs.checked_add(len).ok_or("numeric payload offset overflow")?;
            let copied = if len <= MAX_VALUE_COPY { cursor.data[at..at + len].to_vec() } else { Vec::new() };
            (abs, end, len as u64, copied)
        }
        5 => {
            let (abs, block) = cursor.fixed32()?;
            let end = abs.checked_add(4).ok_or("numeric payload offset overflow")?;
            (abs, end, 4u64, block.to_vec())
        }
        1 => {
            let abs = cursor.base.checked_add(cursor.i).ok_or("numeric payload offset overflow")?;
            cursor.advance(8)?;
            let end = abs.checked_add(8).ok_or("numeric payload offset overflow")?;
            (abs, end, 8u64, cursor.data[cursor.i - 8..cursor.i].to_vec())
        }
        0 => {
            let abs = cursor.base.checked_add(cursor.i).ok_or("numeric payload offset overflow")?;
            let value = cursor.varint()?;
            let end = cursor.base.checked_add(cursor.i).ok_or("numeric payload offset overflow")?;
            let bytes = value.to_le_bytes().to_vec();
            let stored = bytes.len() as u64;
            (abs, end, stored, bytes)
        }
        other => return Err(format!("numeric tensor payload has wire type {other}")),
    };
    append_numeric_bytes(payload, start, end, &bytes, stored, kind)
}

fn numeric_kind_eq(left: &PayloadKind, right: &PayloadKind) -> bool {
    matches!(
        (left, right),
        (PayloadKind::Floats, PayloadKind::Floats)
            | (PayloadKind::Doubles, PayloadKind::Doubles)
            | (PayloadKind::Int32s, PayloadKind::Int32s)
            | (PayloadKind::Int64s, PayloadKind::Int64s)
    )
}

fn append_numeric_bytes(payload: &mut TensorPayload, start: usize, end: usize, bytes: &[u8], stored: u64, kind: PayloadKind) -> Result<()> {
    if stored == 0 {
        return Ok(());
    }
    match &payload.kind {
        PayloadKind::None => {}
        existing if numeric_kind_eq(existing, &kind) => {}
        _ => return Err("tensor initializer mixes numeric payload fields".into()),
    }
    if payload.ranges.len() >= MAX_ITEMS {
        return Err(format!("numeric payload segments exceed {MAX_ITEMS}"));
    }
    let width = match &kind {
        PayloadKind::Floats | PayloadKind::Int32s => 4usize,
        PayloadKind::Doubles | PayloadKind::Int64s => 8usize,
        _ => return Err("numeric payload kind is not numeric".into()),
    };
    if !bytes.is_empty() && bytes.len() % width != 0 {
        return Err("numeric payload segment is not a whole number of values".into());
    }
    if !bytes.is_empty() {
        let have = payload.bytes.len() / width;
        let adding = bytes.len() / width;
        if have.saturating_add(adding) > MAX_ITEMS {
            return Err(format!("numeric values exceed {MAX_ITEMS}"));
        }
    }
    if matches!(payload.kind, PayloadKind::None) {
        payload.kind = kind;
    }
    if end > start {
        payload.ranges.push((start, end));
    }
    payload.stored_len = payload.stored_len.checked_add(stored).ok_or("numeric payload length overflow")?;
    let room = MAX_VALUE_COPY.saturating_sub(payload.bytes.len());
    if room > 0 && !bytes.is_empty() {
        let take = room.min(bytes.len());
        payload.bytes.extend_from_slice(&bytes[..take]);
    }
    Ok(())
}

fn apply_payload(model: &mut Model, tensor: &mut Tensor, payload: &TensorPayload, type_id: i32, cover: bool) -> Result<()> {
    if !cover {
        tensor.byte_length = None;
        tensor.byte_length_state = "unknown";
        tensor.storage_validation = "unknown";
        tensor.file_offset = None;
        tensor.data_offset = None;
        return Ok(());
    }
    for (start, end) in &payload.ranges {
        if end > start {
            model.payloads.push((*start, *end));
        }
    }
    match &payload.kind {
        PayloadKind::None => Ok(()),
        PayloadKind::Strings(terms) => {
            let bytes = terms.iter().try_fold(0u64, |total, term| total.checked_add(term.len() as u64)).ok_or("string data length overflow")?;
            tensor.byte_length = Some(bytes);
            tensor.byte_length_state = "declared";
            tensor.storage_validation = if tensor.elements == Some(terms.len() as u128) { "consistent" } else { "unknown" };
            if let Some((start, _)) = payload.ranges.first() {
                tensor.file_offset = Some(*start as u64);
                tensor.data_offset = Some(*start as u64);
            }
            Ok(())
        }
        PayloadKind::Raw | PayloadKind::Floats | PayloadKind::Doubles | PayloadKind::Int32s | PayloadKind::Int64s => {
            if let Some((start, _)) = payload.ranges.first() {
                tensor.file_offset = Some(*start as u64);
                tensor.data_offset = Some(*start as u64);
            }
            let measured = if payload.stored_len > 0 { payload.stored_len } else { payload.bytes.len() as u64 };
            let (len, validation) = integer_storage(type_id, tensor.elements, payload, measured)?;
            tensor.byte_length = Some(len);
            tensor.byte_length_state = "declared";
            tensor.storage_validation = validation;
            Ok(())
        }
    }
}

fn storage_matches(type_id: i32, elements: Option<u128>, kind: &PayloadKind, len: u64) -> bool {
    let Some(elements) = elements else { return false };
    if let Some(bits) = onnx_packed_bits(type_id) {
        if !matches!(kind, PayloadKind::Raw) {
            return false;
        }
        let expected = elements.saturating_mul(bits as u128).saturating_add(7) / 8;
        return expected == len as u128;
    }
    let Some(width) = onnx_width(type_id) else { return false };
    match kind {
        PayloadKind::Raw | PayloadKind::Floats | PayloadKind::Doubles | PayloadKind::Int32s | PayloadKind::Int64s => {
            elements.saturating_mul(width as u128) == len as u128
        }
        _ => false,
    }
}

fn integer_storage(type_id: i32, elements: Option<u128>, payload: &TensorPayload, measured: u64) -> Result<(u64, &'static str)> {
    let narrowed = matches!(payload.kind, PayloadKind::Int32s | PayloadKind::Int64s)
        && payload.stored_len == payload.bytes.len() as u64
        && !payload.bytes.is_empty();
    if narrowed {
        if let Some(native) = integer_native_length(type_id, &payload.kind, &payload.bytes)? {
            let count = integer_value_count(&payload.kind, payload.bytes.len());
            let validation = if elements == Some(count) { "consistent" } else { "unknown" };
            return Ok((native, validation));
        }
        return Ok((measured, "unknown"));
    }
    let validation = if storage_matches(type_id, elements, &payload.kind, measured) { "consistent" } else { "unknown" };
    Ok((measured, validation))
}

fn integer_value_count(kind: &PayloadKind, len: usize) -> u128 {
    let width = match kind {
        PayloadKind::Int32s => 4usize,
        PayloadKind::Int64s => 8usize,
        _ => 1usize,
    };
    (len / width) as u128
}

fn int32_carrier(type_id: i32) -> bool {
    matches!(type_id, 2 | 3 | 4 | 5 | 6 | 9 | 10 | 12 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28)
}

fn int32_value_fits(type_id: i32, value: i64) -> bool {
    match type_id {
        6 | 12 => true,
        2 | 17 | 18 | 19 | 20 | 24 => (0..=255).contains(&value),
        3 => (-128..=127).contains(&value),
        4 | 10 | 16 => (0..=65_535).contains(&value),
        5 => (-32_768..=32_767).contains(&value),
        9 => value == 0 || value == 1,
        21 | 23 | 25 | 27 | 28 => packed_bits_fit(type_id, value, false),
        22 | 26 => packed_bits_fit(type_id, value, true),
        _ => false,
    }
}

fn packed_bits_fit(type_id: i32, value: i64, signed: bool) -> bool {
    let Some(bits) = onnx_packed_bits(type_id) else { return false };
    if bits == 0 || bits >= 63 {
        return false;
    }
    if signed {
        let limit = 1i64 << (bits - 1);
        (-limit..limit).contains(&value)
    } else {
        value >= 0 && (value as u64) < (1u64 << bits)
    }
}

fn integer_native_length(type_id: i32, kind: &PayloadKind, bytes: &[u8]) -> Result<Option<u64>> {
    let width = match kind {
        PayloadKind::Int32s => 4usize,
        PayloadKind::Int64s => 8usize,
        _ => return Ok(None),
    };
    if bytes.is_empty() || bytes.len() % width != 0 {
        return Ok(None);
    }
    let count = (bytes.len() / width) as u128;
    let fits = match kind {
        PayloadKind::Int64s => matches!(type_id, 7 | 13),
        PayloadKind::Int32s => {
            if !int32_carrier(type_id) {
                false
            } else if matches!(type_id, 6 | 12) {
                true
            } else {
                let mut ok = true;
                for chunk in bytes.chunks(4) {
                    check_work()?;
                    let value = i32::from_le_bytes(chunk.try_into().unwrap()) as i64;
                    if !int32_value_fits(type_id, value) {
                        ok = false;
                        break;
                    }
                }
                ok
            }
        }
        _ => false,
    };
    if !fits {
        return Ok(None);
    }
    if let Some(bits) = onnx_packed_bits(type_id) {
        let Some(total_bits) = count.checked_mul(bits as u128) else { return Ok(None) };
        let Some(rounded) = total_bits.checked_add(7) else { return Ok(None) };
        return Ok(u64::try_from(rounded / 8).ok());
    }
    let Some(element) = onnx_width(type_id) else { return Ok(None) };
    let Some(total) = count.checked_mul(element as u128) else { return Ok(None) };
    Ok(u64::try_from(total).ok())
}

fn narrow_shown(type_id: i32, value: i64) -> Option<Json> {
    if matches!(type_id, 2 | 3 | 4 | 5 | 9) && int32_value_fits(type_id, value) {
        Some(Num(value.to_string()))
    } else {
        None
    }
}

fn payload_numbers(type_id: i32, payload: &TensorPayload) -> Option<Vec<Json>> {
    let bytes = payload.bytes.as_slice();
    if bytes.is_empty() {
        return None;
    }
    let mut values = Vec::new();
    match (type_id, &payload.kind) {
        (1, PayloadKind::Floats | PayloadKind::Raw) => {
            if bytes.len() % 4 != 0 { return None; }
            for chunk in bytes.chunks(4) {
                let value = f32::from_le_bytes(chunk.try_into().ok()?);
                if !value.is_finite() { return None; }
                if values.len() < MAX_TERMS {
                    values.push(Num(format!("{value}")));
                }
            }
        }
        (11, PayloadKind::Doubles | PayloadKind::Raw) => {
            if bytes.len() % 8 != 0 { return None; }
            for chunk in bytes.chunks(8) {
                let value = f64::from_le_bytes(chunk.try_into().ok()?);
                if !value.is_finite() { return None; }
                if values.len() < MAX_TERMS {
                    values.push(Num(format!("{value}")));
                }
            }
        }
        (6, PayloadKind::Int32s | PayloadKind::Raw) => {
            if bytes.len() % 4 != 0 { return None; }
            for chunk in bytes.chunks(4) {
                let value = i32::from_le_bytes(chunk.try_into().ok()?);
                if values.len() < MAX_TERMS {
                    values.push(Num(value.to_string()));
                }
            }
        }
        (7, PayloadKind::Int64s | PayloadKind::Raw) => {
            if bytes.len() % 8 != 0 { return None; }
            for chunk in bytes.chunks(8) {
                let value = i64::from_le_bytes(chunk.try_into().ok()?);
                if values.len() < MAX_TERMS {
                    values.push(Num(value.to_string()));
                }
            }
        }
        (12, PayloadKind::Int32s | PayloadKind::Raw) => {
            if bytes.len() % 4 != 0 { return None; }
            for chunk in bytes.chunks(4) {
                let value = u32::from_le_bytes(chunk.try_into().ok()?);
                if values.len() < MAX_TERMS {
                    values.push(Num(value.to_string()));
                }
            }
        }
        (13, PayloadKind::Int64s | PayloadKind::Raw) => {
            if bytes.len() % 8 != 0 { return None; }
            for chunk in bytes.chunks(8) {
                let value = u64::from_le_bytes(chunk.try_into().ok()?);
                if values.len() < MAX_TERMS {
                    values.push(Num(value.to_string()));
                }
            }
        }
        (2 | 3 | 4 | 5 | 9, PayloadKind::Int32s) => {
            if bytes.len() % 4 != 0 { return None; }
            for chunk in bytes.chunks(4) {
                let value = i32::from_le_bytes(chunk.try_into().ok()?) as i64;
                values.push(narrow_shown(type_id, value)?);
                if values.len() > MAX_TERMS {
                    values.truncate(MAX_TERMS);
                }
            }
        }
        _ => return None,
    }
    Some(values)
}

fn payload_scalar(type_id: i32, payload: &TensorPayload) -> Option<(&'static str, Json)> {
    let bytes = payload.bytes.as_slice();
    match (&payload.kind, type_id, bytes.len()) {
        (PayloadKind::Floats | PayloadKind::Raw, 1, 4) => {
            let value = f32::from_le_bytes(bytes.try_into().ok()?);
            value.is_finite().then(|| ("float", Num(format!("{value}"))))
        }
        (PayloadKind::Doubles | PayloadKind::Raw, 11, 8) => {
            let value = f64::from_le_bytes(bytes.try_into().ok()?);
            value.is_finite().then(|| ("float", Num(format!("{value}"))))
        }
        (PayloadKind::Int32s | PayloadKind::Raw, 6, 4) => {
            Some(("int", Num(i32::from_le_bytes(bytes.try_into().ok()?).to_string())))
        }
        (PayloadKind::Int32s | PayloadKind::Raw, 12, 4) => {
            Some(("int", Num(u32::from_le_bytes(bytes.try_into().ok()?).to_string())))
        }
        (PayloadKind::Int64s | PayloadKind::Raw, 7, 8) => {
            Some(("int", Num(i64::from_le_bytes(bytes.try_into().ok()?).to_string())))
        }
        (PayloadKind::Int64s | PayloadKind::Raw, 13, 8) => {
            Some(("int", Num(u64::from_le_bytes(bytes.try_into().ok()?).to_string())))
        }
        (PayloadKind::Int32s, 6, 8) => {
            let wide = i64::from_le_bytes(bytes.try_into().ok()?);
            i32::try_from(wide).ok().map(|value| ("int", Num(value.to_string())))
        }
        (PayloadKind::Int32s, 2 | 3 | 4 | 5 | 9, 4) => {
            let value = i32::from_le_bytes(bytes.try_into().ok()?) as i64;
            narrow_shown(type_id, value).map(|number| ("int", number))
        }
        _ => None,
    }
}

fn parse_node(cursor: &mut Cursor, model: &mut Model, index_of: &mut BTreeMap<String, usize>, graph: usize, abs: usize, local_tensors: &mut usize, local_op: usize) -> Result<()> {
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut name = String::new();
    let mut op_type = String::new();
    let mut domain = None;
    let mut doc_string = None;
    let mut attributes = Vec::new();
    let message_end = cursor.base.checked_add(cursor.data.len()).ok_or("protobuf offset overflow")?;
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                let (text, _, _) = cursor.text()?;
                if !text.is_empty() {
                    push_item(&mut inputs, s(&text), "operator inputs")?;
                    ensure_node_tensor(model, index_of, graph, &text, abs, local_tensors)?;
                }
            }
            2 => {
                expect_wire(wire, 2, field)?;
                let (text, _, _) = cursor.text()?;
                if !text.is_empty() {
                    push_item(&mut outputs, s(&text), "operator outputs")?;
                    ensure_node_tensor(model, index_of, graph, &text, abs, local_tensors)?;
                }
            }
            3 => {
                expect_wire(wire, 2, field)?;
                name = cursor.text()?.0;
            }
            4 => {
                expect_wire(wire, 2, field)?;
                op_type = cursor.text()?.0;
            }
            5 => {
                expect_wire(wire, 2, field)?;
                let (attr_abs, start, len) = cursor.delimited()?;
                attributes.push((attr_abs, start, len));
            }
            6 => {
                expect_wire(wire, 2, field)?;
                doc_string = Some(cursor.text()?.0);
            }
            7 => {
                expect_wire(wire, 2, field)?;
                domain = Some(cursor.text()?.0);
            }
            9 => {
                expect_wire(wire, 2, field)?;
                let (prop_abs, start, len) = cursor.delimited()?;
                let mut nested = cursor.nest(start, len)?;
                parse_string_prop(&mut nested, model, &format!("graph.{graph}.op.{local_op}"), prop_abs)?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if op_type.is_empty() {
        return Err("operator is missing op_type".into());
    }
    for (attr_abs, start, len) in attributes {
        check_work()?;
        let mut nested = cursor.nest(start, len)?;
        parse_attribute(&mut nested, model, graph, &op_type, attr_abs)?;
    }
    let shown = if domain.as_ref().map(|value| !value.is_empty()).unwrap_or(false) {
        format!("{}/{}", domain.unwrap(), op_type)
    } else {
        op_type
    };
    if !name.is_empty() {
        add_meta(model, &format!("graph.{graph}.op.{local_op}.name"), "STRING", s(&name), abs as u64, name.len() as u64)?;
    }
    if let Some(text) = doc_string.as_ref().filter(|text| !text.is_empty()) {
        add_meta(model, &format!("graph.{graph}.op.{local_op}.doc_string"), "STRING", s(text), abs as u64, text.len() as u64)?;
    }
    push_item(&mut model.ops, Op {
        graph,
        op: shown,
        opcode_index: None,
        custom_code: None,
        inputs,
        outputs,
        source_offset: abs as u64,
        source_length: message_end.saturating_sub(abs) as u64,
    }, "operators")
}

fn ensure_node_tensor(model: &mut Model, index_of: &mut BTreeMap<String, usize>, graph: usize, name: &str, abs: usize, local_tensors: &mut usize) -> Result<()> {
    check_work()?;
    let key = format!("{graph}:{name}");
    if index_of.contains_key(&key) {
        return Ok(());
    }
    let mut tensor = blank_tensor(graph, name.to_string(), abs as u64);
    tensor.graph_index = *local_tensors;
    *local_tensors += 1;
    index_of.insert(key, model.tensors.len());
    push_item(&mut model.tensors, tensor, "tensors")
}

fn parse_attribute(cursor: &mut Cursor, model: &mut Model, graph: usize, op_type: &str, abs: usize) -> Result<()> {
    let mut name = String::new();
    let mut float_value = None;
    let mut int_value = None;
    let mut strings = Vec::new();
    let mut floats = Vec::new();
    let mut ints = Vec::new();
    let mut subgraphs = Vec::new();
    while let Some((field, wire)) = cursor.tag()? {
        check_work()?;
        match field {
            1 => {
                expect_wire(wire, 2, field)?;
                name = cursor.text()?.0;
            }
            2 => {
                expect_wire(wire, 5, field)?;
                let (_abs, block) = cursor.fixed32()?;
                float_value = Some(f32::from_le_bytes(block));
            }
            3 => {
                expect_wire(wire, 0, field)?;
                int_value = Some(cursor.varint()? as i64);
            }
            4 => {
                expect_wire(wire, 2, field)?;
                push_item(&mut strings, cursor.text()?.0, "attribute strings")?;
            }
            6 | 11 => {
                expect_wire(wire, 2, field)?;
                let (_abs, start, len) = cursor.delimited()?;
                push_item(&mut subgraphs, (start, len), "subgraphs")?;
            }
            7 => read_packed_f32(cursor, wire, &mut floats)?,
            8 => read_packed_varints(cursor, wire, &mut ints)?,
            9 => {
                expect_wire(wire, 2, field)?;
                push_item(&mut strings, cursor.text()?.0, "attribute strings")?;
            }
            _ => cursor.skip(wire)?,
        }
    }
    if name.is_empty() {
        return Err("attribute is missing a name".into());
    }
    if is_threshold_key(&name) {
        if let Some(value) = float_value {
            if value.is_finite() {
                add_threshold(model, format!("graph:{graph}:op:{op_type}:{name}"), name.clone(), Num(format!("{value}")), "float")?;
            } else {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("graph {graph} attribute {name} is a non-finite threshold"));
            }
        } else if let Some(value) = int_value {
            add_threshold(model, format!("graph:{graph}:op:{op_type}:{name}"), name.clone(), Num(value.to_string()), "int")?;
        } else if !floats.is_empty() {
            let finite: Vec<Json> = floats.iter().copied().filter(|value| value.is_finite()).map(|value| Num(format!("{value}"))).take(MAX_TERMS).collect();
            if finite.len() != floats.len() || floats.len() > MAX_TERMS {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("graph {graph} attribute {name} retained {} of {} threshold values", finite.len(), floats.len()));
            }
            note_number_list(model, &format!("graph:{graph}:op:{op_type}:{name}"), &name, &finite, "float")?;
        } else if !ints.is_empty() {
            let values: Vec<Json> = ints.iter().take(MAX_TERMS).map(|value| Num(value.to_string())).collect();
            if ints.len() > MAX_TERMS {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("graph {graph} attribute {name} retained {MAX_TERMS} of {} threshold values", ints.len()));
            }
            note_number_list(model, &format!("graph:{graph}:op:{op_type}:{name}"), &name, &values, "int")?;
        } else if strings.len() == 1 {
            note_threshold_text(model, &format!("graph:{graph}:op:{op_type}"), &name, &strings[0])?;
        } else if strings.len() > 1 {
            let mut numbers = Vec::new();
            for text in &strings {
                if let Some(number) = parse_number(text) {
                    if numbers.len() < MAX_TERMS {
                        numbers.push(number);
                    }
                }
            }
            if numbers.len() != strings.len() || strings.len() > MAX_TERMS {
                model.threshold_coverage = "partial";
                model.limitations.push(format!("graph {graph} attribute {name} retained {} of {} threshold values", numbers.len(), strings.len()));
            }
            note_number_list(model, &format!("graph:{graph}:op:{op_type}:{name}"), &name, &numbers, "text")?;
        } else {
            model.threshold_coverage = "partial";
            model.limitations.push(format!("graph {graph} attribute {name} is a threshold whose value was not decoded"));
        }
    }
    if is_label_key(&name) && !strings.is_empty() && strings.iter().all(|term| term.chars().count() <= 80) {
        add_words(model, format!("graph:{graph}:op:{op_type}:{name}"), strings)?;
    }
    let nested_name = if name.is_empty() { format!("{op_type}:subgraph") } else { format!("{op_type}:{name}") };
    for (start, len) in subgraphs {
        check_work()?;
        let mut nested = cursor.nest(start, len)?;
        parse_onnx_graph(&mut nested, model, &nested_name)?;
    }
    let _ = (abs, graph);
    Ok(())
}

fn read_packed_f32(cursor: &mut Cursor, wire: u32, values: &mut Vec<f32>) -> Result<()> {
    match wire {
        5 => {
            if values.len() >= MAX_ITEMS {
                return Err(format!("attribute values exceed {MAX_ITEMS}"));
            }
            let (_abs, block) = cursor.fixed32()?;
            values.push(f32::from_le_bytes(block));
            Ok(())
        }
        2 => {
            let (_abs, start, len) = cursor.delimited()?;
            if len % 4 != 0 {
                return Err("packed float attribute length is not a multiple of 4".into());
            }
            if len / 4 > MAX_ITEMS || values.len().saturating_add(len / 4) > MAX_ITEMS {
                return Err(format!("attribute values exceed {MAX_ITEMS}"));
            }
            for offset in (0..len).step_by(4) {
                let mut block = [0u8; 4];
                block.copy_from_slice(&cursor.data[start + offset..start + offset + 4]);
                values.push(f32::from_le_bytes(block));
            }
            Ok(())
        }
        other => Err(format!("float attribute has wire type {other}")),
    }
}

fn read_packed_varints(cursor: &mut Cursor, wire: u32, values: &mut Vec<i64>) -> Result<()> {
    match wire {
        0 => {
            if values.len() >= MAX_ITEMS {
                return Err(format!("attribute values exceed {MAX_ITEMS}"));
            }
            values.push(cursor.varint()? as i64);
            Ok(())
        }
        2 => {
            let (_abs, start, len) = cursor.delimited()?;
            let mut nested = cursor.nest(start, len)?;
            while nested.i < nested.data.len() {
                if values.len() >= MAX_ITEMS {
                    return Err(format!("attribute values exceed {MAX_ITEMS}"));
                }
                values.push(nested.varint()? as i64);
            }
            Ok(())
        }
        other => Err(format!("int attribute has wire type {other}")),
    }
}

fn structural_hash(data: &[u8], payloads: &[(usize, usize)]) -> Result<(String, u64)> {
    let mut ranges: Vec<(usize, usize)> = payloads.iter().copied().filter(|(start, end)| end > start && *start < data.len()).map(|(start, end)| (start, end.min(data.len()))).collect();
    ranges.sort_unstable();
    let mut merged = Vec::new();
    for (start, end) in ranges {
        if let Some((_, last_end)) = merged.last_mut() {
            if start <= *last_end {
                *last_end = (*last_end).max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut hasher = Sha256::new();
    let mut hashed = 0u64;
    let mut cursor = 0usize;
    for (start, end) in merged {
        if start > cursor {
            hasher.update(&data[cursor..start]);
            hashed += (start - cursor) as u64;
        }
        cursor = end.max(cursor);
    }
    if cursor < data.len() {
        hasher.update(&data[cursor..]);
        hashed += (data.len() - cursor) as u64;
    }
    Ok((hex(&hasher.finish()), hashed))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finish())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    len: usize,
    bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; 64],
            len: 0,
            bits: 0,
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.len > 0 {
            let take = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 64 {
                self.block();
                self.len = 0;
            }
        }
        while data.len() >= 64 {
            self.buf.copy_from_slice(&data[..64]);
            self.block();
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.len = data.len();
        }
    }
    fn finish(mut self) -> [u8; 32] {
        let mut block = [0u8; 64];
        block[..self.len].copy_from_slice(&self.buf[..self.len]);
        block[self.len] = 0x80;
        if self.len >= 56 {
            self.buf = block;
            self.block();
            block = [0u8; 64];
        }
        block[56..].copy_from_slice(&self.bits.to_be_bytes());
        self.buf = block;
        self.block();
        let mut out = [0u8; 32];
        for (index, value) in self.h.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
        }
        out
    }
    fn block(&mut self) {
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
            words[index] = u32::from_be_bytes(self.buf[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7) ^ words[index - 15].rotate_right(18) ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17) ^ words[index - 2].rotate_right(19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16].wrapping_add(s0).wrapping_add(words[index - 7]).wrapping_add(s1);
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut h = self.h[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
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
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
}
