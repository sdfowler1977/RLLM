//! recover_protobuf_descriptors: the FileDescriptorProto recovery of the
//! REA 7.0.0→7.1.0 npm-delta, ported from
//! src/dotnet/protobuf/ManagedProtobufDescriptors.ts with the contract of
//! src/domain/managed/protobufDescriptors.ts.
//!
//! One managed PE assembly is read in process. Every static constructor that
//! hands concatenated string literals to System.Convert.FromBase64String is
//! a decode site; the decoded bytes are validated as a FileDescriptorProto
//! wire message, summarised (file, package, syntax, dependencies, message,
//! enum and service names), deduplicated by file name, dependency-ordered,
//! and concatenated into one descriptor set. Well-known files the upstream
//! SDK bundles are embedded below as their exact encodings. Nothing is
//! loaded, linked or executed, and no protobuf runtime is consulted: the
//! wire walk is this module's own.

use super::cil_scan::{native_implementation, CilScan, METHOD_DEF_TABLE};
use super::{n_u64, obj, opt_i64, require_text, s, strings};
use crate::Json;
use crate::Json::{Arr, Bool, Null};
use std::collections::{BTreeSet, HashMap, HashSet};

const DEFAULT_MAX_SNAPSHOT_BYTES: i64 = 128 * 1024 * 1024;
const DEFAULT_MAX_REPRESENTATION_BYTES: i64 = 64 * 1024 * 1024;
const DEFAULT_MAX_DESCRIPTOR_BYTES: i64 = 64 * 1024 * 1024;
const MAX_DESCRIPTOR_BYTES_LIMIT: i64 = 256 * 1024 * 1024;
const DEFAULT_MAX_DESCRIPTOR_DEPTH: i64 = 100;
const MAX_DESCRIPTOR_DEPTH_LIMIT: i64 = 1000;

/// The upstream representation-limit message, verbatim.
fn representation_message(maximum: i64) -> String {
    format!(
        "Managed metadata exceeds max_metadata_representation_bytes={maximum} bytes. Increase max_metadata_representation_bytes on the next inspection (the issue's limit records the control), or select fewer type_names for member inspection. No REA restart is required; snapshot, transport and host memory limits are independent."
    )
}

// ---------------------------------------------------------------------------
// Strict base64: the upstream BASE64 regex plus the Buffer.from reading.
// ---------------------------------------------------------------------------

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict base64 decode: the whole text must be the `^[A-Za-z0-9+/]*={0,2}$`
/// shape on a multiple of four characters; padding only ends the text.
fn base64_decode_strict(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut padding = 0usize;
    for byte in bytes {
        if *byte == b'=' {
            padding += 1;
            if padding > 2 {
                return None;
            }
        } else if padding > 0 {
            // A character after padding is not the ={0,2} tail.
            return None;
        } else {
            base64_value(*byte)?;
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        if *byte == b'=' {
            break;
        }
        accumulator = (accumulator << 6) | u32::from(base64_value(*byte)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// The protobuf wire format: tags, varints and the generic field skip.
// ---------------------------------------------------------------------------

/// One little-endian base-128 varint: the value and the bytes it used.
fn read_varint(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut used = 0usize;
    loop {
        let byte = *bytes.get(at + used)?;
        used += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((result, used));
        }
        shift += 7;
        if used >= 10 {
            return None;
        }
    }
}

/// Skip one field value of `wire_type` starting at `at`, groups included;
/// the position past the value.
fn skip_field(bytes: &[u8], at: usize, wire_type: u8) -> Option<usize> {
    match wire_type {
        0 => {
            let (_, used) = read_varint(bytes, at)?;
            Some(at + used)
        }
        1 => (at + 8 <= bytes.len()).then_some(at + 8),
        2 => {
            let (length, used) = read_varint(bytes, at)?;
            let end = at.checked_add(used)?.checked_add(length as usize)?;
            (end <= bytes.len()).then_some(end)
        }
        3 => {
            // A start group: skip to the matching end group, nesting-aware.
            let mut cursor = at;
            let mut depth = 1usize;
            while depth > 0 {
                let (tag, used) = read_varint(bytes, cursor)?;
                cursor += used;
                let inner = (tag & 7) as u8;
                if inner == 3 {
                    depth += 1;
                } else if inner == 4 {
                    depth -= 1;
                } else {
                    cursor = skip_field(bytes, cursor, inner)?;
                }
            }
            Some(cursor)
        }
        4 => None,
        5 => (at + 4 <= bytes.len()).then_some(at + 4),
        _ => None,
    }
}

/// Read one length-prefixed string at `at`; the text and the position past
/// it.
fn take_string(bytes: &[u8], at: usize) -> Option<(String, usize)> {
    let (length, used) = read_varint(bytes, at)?;
    let start = at + used;
    let end = start.checked_add(length as usize)?;
    if end > bytes.len() {
        return None;
    }
    Some((
        String::from_utf8_lossy(&bytes[start..end]).into_owned(),
        end,
    ))
}

// ---------------------------------------------------------------------------
// The FileDescriptorProto the summarize step reads.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ProtoFile {
    name: String,
    package: String,
    syntax: String,
    dependencies: Vec<String>,
    message_types: Vec<String>,
    enum_types: Vec<String>,
    services: Vec<ProtoService>,
}

struct ProtoService {
    name: String,
    methods: Vec<ProtoMethod>,
}

struct ProtoMethod {
    name: String,
    input_type: String,
    output_type: String,
    client_streaming: bool,
    server_streaming: bool,
}

enum WalkError {
    /// The bytes are not a well-formed wire message.
    Malformed,
    /// A descriptor nests messages deeper than the depth bound.
    Depth,
}

/// The message type id the shape walk starts at.
const M_ROOT: usize = M_FILE_DESCRIPTOR_PROTO;

/// The child ids the shape walk recurses into for one message type.
fn child_of(schema: usize, number: u64) -> Option<usize> {
    MESSAGE_CHILDREN[schema]
        .iter()
        .find(|(child_number, _)| *child_number == number)
        .map(|(_, child)| *child)
}

/// The upstream descriptorShape walk: validate the wire format and the
/// message-nesting depth. `objects` counts the messages walked, the way the
/// upstream charge counts them.
fn walk(schema: usize, span: &[u8], depth: usize, max_depth: usize, objects: &mut i64) -> Result<(), WalkError> {
    if depth > max_depth {
        return Err(WalkError::Depth);
    }
    let mut at = 0usize;
    while at < span.len() {
        let (tag, used) = read_varint(span, at).ok_or(WalkError::Malformed)?;
        let number = tag >> 3;
        let wire = (tag & 7) as u8;
        if number == 0 {
            return Err(WalkError::Malformed);
        }
        at += used;
        match wire {
            2 => {
                let (length, value_used) = read_varint(span, at).ok_or(WalkError::Malformed)?;
                let start = at + value_used;
                let end = start
                    .checked_add(length as usize)
                    .ok_or(WalkError::Malformed)?;
                if end > span.len() {
                    return Err(WalkError::Malformed);
                }
                if let Some(child) = child_of(schema, number) {
                    *objects += 1;
                    walk(child, &span[start..end], depth + 1, max_depth, objects)?;
                }
                at = end;
            }
            0 | 1 | 3 | 5 => {
                at = skip_field(span, at, wire).ok_or(WalkError::Malformed)?;
            }
            _ => return Err(WalkError::Malformed),
        }
    }
    Ok(())
}

/// The name a nested DescriptorProto or EnumDescriptorProto carries (field
/// 1), when it is well formed.
fn nested_name(bytes: &[u8]) -> Result<Option<String>, ()> {
    let mut at = 0usize;
    while at < bytes.len() {
        let (tag, used) = read_varint(bytes, at).ok_or(())?;
        let number = tag >> 3;
        let wire = (tag & 7) as u8;
        at += used;
        if number == 1 {
            if wire != 2 {
                return Err(());
            }
            let (text, _end) = take_string(bytes, at).ok_or(())?;
            return Ok(Some(text));
        }
        at = skip_field(bytes, at, wire).ok_or(())?;
    }
    Ok(None)
}

/// One ServiceDescriptorProto: its name and its methods.
fn parse_service(bytes: &[u8]) -> Result<ProtoService, ()> {
    let mut service = ProtoService {
        name: String::new(),
        methods: Vec::new(),
    };
    let mut at = 0usize;
    while at < bytes.len() {
        let (tag, used) = read_varint(bytes, at).ok_or(())?;
        let number = tag >> 3;
        let wire = (tag & 7) as u8;
        at += used;
        match (number, wire) {
            (1, 2) => {
                let (text, end) = take_string(bytes, at).ok_or(())?;
                service.name = text;
                at = end;
            }
            (2, 2) => {
                let (length, value_used) = read_varint(bytes, at).ok_or(())?;
                let start = at + value_used;
                let end = start.checked_add(length as usize).ok_or(())?;
                if end > bytes.len() {
                    return Err(());
                }
                service.methods.push(parse_method(&bytes[start..end])?);
                at = end;
            }
            _ => {
                at = skip_field(bytes, at, wire).ok_or(())?;
            }
        }
    }
    Ok(service)
}

/// One MethodDescriptorProto.
fn parse_method(bytes: &[u8]) -> Result<ProtoMethod, ()> {
    let mut method = ProtoMethod {
        name: String::new(),
        input_type: String::new(),
        output_type: String::new(),
        client_streaming: false,
        server_streaming: false,
    };
    let mut at = 0usize;
    while at < bytes.len() {
        let (tag, used) = read_varint(bytes, at).ok_or(())?;
        let number = tag >> 3;
        let wire = (tag & 7) as u8;
        at += used;
        match (number, wire) {
            (1 | 2 | 3, 2) => {
                let (text, end) = take_string(bytes, at).ok_or(())?;
                match number {
                    1 => method.name = text,
                    2 => method.input_type = text,
                    _ => method.output_type = text,
                }
                at = end;
            }
            (5 | 6, 0) => {
                let (value, used) = read_varint(bytes, at).ok_or(())?;
                at += used;
                if number == 5 {
                    method.client_streaming = value != 0;
                } else {
                    method.server_streaming = value != 0;
                }
            }
            _ => {
                at = skip_field(bytes, at, wire).ok_or(())?;
            }
        }
    }
    Ok(method)
}

/// Validate one decoded descriptor and extract the fields the summarize
/// step reads. `None` as the depth bound skips the nesting check (the
/// upstream walk applies it only to recovered descriptors); the object
/// charge is returned with the parse.
fn parse_file(bytes: &[u8], max_depth: Option<usize>) -> Result<(ProtoFile, i64), WalkError> {
    let mut objects = 0i64;
    match max_depth {
        Some(depth) => walk(M_ROOT, bytes, 0, depth, &mut objects)?,
        None => {
            // The wire format is still validated; the depth bound does not
            // apply to the trusted bundled encodings.
            walk(M_ROOT, bytes, 0, usize::MAX, &mut objects)?
        }
    }
    let mut out = ProtoFile::default();
    let mut at = 0usize;
    while at < bytes.len() {
        let (tag, used) = read_varint(bytes, at).ok_or(WalkError::Malformed)?;
        let number = tag >> 3;
        let wire = (tag & 7) as u8;
        at += used;
        // Every FileDescriptorProto field the reader knows is
        // length-delimited; a known number on another wire type is a
        // malformed descriptor, as the upstream SDK parse refuses it.
        if matches!(number, 1..=9 | 12) && wire != 2 {
            return Err(WalkError::Malformed);
        }
        match number {
            1 => {
                let (text, end) = take_string(bytes, at).ok_or(WalkError::Malformed)?;
                out.name = text;
                at = end;
            }
            2 => {
                let (text, end) = take_string(bytes, at).ok_or(WalkError::Malformed)?;
                out.package = text;
                at = end;
            }
            3 => {
                let (text, end) = take_string(bytes, at).ok_or(WalkError::Malformed)?;
                out.dependencies.push(text);
                at = end;
            }
            12 => {
                let (text, end) = take_string(bytes, at).ok_or(WalkError::Malformed)?;
                out.syntax = text;
                at = end;
            }
            4 | 5 => {
                let (length, value_used) = read_varint(bytes, at).ok_or(WalkError::Malformed)?;
                let start = at + value_used;
                let end = start
                    .checked_add(length as usize)
                    .ok_or(WalkError::Malformed)?;
                if end > bytes.len() {
                    return Err(WalkError::Malformed);
                }
                let name = nested_name(&bytes[start..end]).ok().flatten();
                if number == 4 {
                    out.message_types.push(name.unwrap_or_default());
                } else {
                    out.enum_types.push(name.unwrap_or_default());
                }
                at = end;
            }
            6 => {
                let (length, value_used) = read_varint(bytes, at).ok_or(WalkError::Malformed)?;
                let start = at + value_used;
                let end = start
                    .checked_add(length as usize)
                    .ok_or(WalkError::Malformed)?;
                if end > bytes.len() {
                    return Err(WalkError::Malformed);
                }
                out.services.push(parse_service(&bytes[start..end]).map_err(|_| WalkError::Malformed)?);
                at = end;
            }
            _ => {
                at = skip_field(bytes, at, wire).ok_or(WalkError::Malformed)?;
            }
        }
    }
    Ok((out, objects))
}

// ---------------------------------------------------------------------------
// The recovery itself.
// ---------------------------------------------------------------------------

/// One recovered descriptor: its name, its parsed shape, its summary row and
/// its decoded bytes.
struct RecoveredEntry {
    name: String,
    file: ProtoFile,
    summary: Json,
    bytes: Vec<u8>,
}

/// The mutable state the admit step charges against. `descriptor_bytes` is
/// the assembly-wide accumulator the upstream `recover` keeps, so the byte
/// limit spans every static constructor, not one.
struct Admit<'a> {
    recovered: &'a mut Vec<RecoveredEntry>,
    index: &'a mut HashMap<String, usize>,
    rejected: &'a mut Vec<Json>,
    descriptor_bytes: &'a mut i64,
    max_descriptor_bytes: i64,
    max_descriptor_depth: i64,
    max_representation: i64,
    representation: i64,
    duplicates: i64,
    conflicting_duplicates: i64,
}

impl Admit<'_> {
    fn admit(&mut self, text: &str, type_name: &str, method_token: &str) -> Result<(), String> {
        let decoded = match base64_decode_strict(text) {
            Some(decoded) => decoded,
            None => {
                self.rejected.push(obj(vec![
                    ("type", s(type_name)),
                    ("method_token", s(method_token)),
                    ("reason", s("the concatenated literals are not base64")),
                ]));
                return Ok(());
            }
        };
        *self.descriptor_bytes += decoded.len() as i64;
        if *self.descriptor_bytes > self.max_descriptor_bytes {
            return Err(format!(
                "Recovered descriptors exceed max_descriptor_bytes={}",
                self.max_descriptor_bytes
            ));
        }
        let (file, objects) = match parse_file(&decoded, Some(self.max_descriptor_depth as usize))
        {
            Ok(parsed) => parsed,
            Err(WalkError::Depth) => {
                return Err(format!(
                    "A descriptor nests messages deeper than max_descriptor_depth={}",
                    self.max_descriptor_depth
                ))
            }
            Err(WalkError::Malformed) => {
                self.rejected.push(obj(vec![
                    ("type", s(type_name)),
                    ("method_token", s(method_token)),
                    ("reason", s("the decoded bytes are not a FileDescriptorProto")),
                ]));
                return Ok(());
            }
        };
        self.representation += objects * 256;
        if self.representation > self.max_representation {
            return Err(representation_message(self.max_representation));
        }
        if file.name.is_empty() {
            self.rejected.push(obj(vec![
                ("type", s(type_name)),
                ("method_token", s(method_token)),
                ("reason", s("the FileDescriptorProto names no file")),
            ]));
            return Ok(());
        }
        if let Some(&position) = self.index.get(&file.name) {
            self.duplicates += 1;
            if self.recovered[position].bytes != decoded {
                self.conflicting_duplicates += 1;
            }
            return Ok(());
        }
        let summary = summarize(&file, &decoded, type_name, method_token, "assembly");
        self.index.insert(file.name.clone(), self.recovered.len());
        self.recovered.push(RecoveredEntry {
            name: file.name.clone(),
            file,
            summary,
            bytes: decoded,
        });
        Ok(())
    }
}

/// The upstream summarize step: one descriptor row.
fn summarize(file: &ProtoFile, bytes: &[u8], type_name: &str, method_token: &str, source: &str) -> Json {
    let syntax = if file.syntax.is_empty() {
        "proto2"
    } else {
        file.syntax.as_str()
    };
    let services: Vec<Json> = file
        .services
        .iter()
        .map(|service| {
            let methods: Vec<Json> = service
                .methods
                .iter()
                .map(|method| {
                    obj(vec![
                        ("name", s(&method.name)),
                        ("input_type", s(&method.input_type)),
                        ("output_type", s(&method.output_type)),
                        ("client_streaming", Bool(method.client_streaming)),
                        ("server_streaming", Bool(method.server_streaming)),
                    ])
                })
                .collect();
            obj(vec![("name", s(&service.name)), ("methods", Arr(methods))])
        })
        .collect();
    obj(vec![
        ("type", s(type_name)),
        ("method_token", s(method_token)),
        ("source", s(source)),
        ("file", s(&file.name)),
        ("package", s(&file.package)),
        ("syntax", s(syntax)),
        ("dependencies", strings(&file.dependencies)),
        ("message_types", strings(&file.message_types)),
        ("enum_types", strings(&file.enum_types)),
        ("services", Arr(services)),
        ("bytes", n_u64(bytes.len() as u64)),
        ("sha256", s(&crate::plist::sha256(bytes))),
    ])
}

/// True when the call token names System.Convert.FromBase64String, memoised
/// per MemberRef row.
fn is_from_base64(scan: &CilScan, token: u32, cache: &mut HashMap<usize, bool>) -> bool {
    if token >> 24 != 0x0a {
        return false;
    }
    let rid = (token & 0x00ff_ffff) as usize;
    if let Some(&known) = cache.get(&rid) {
        return known;
    }
    let matches = scan.member_ref(rid).is_some_and(|member| {
        if member.name != "FromBase64String" {
            return false;
        }
        // The parent must be a valid TypeRef coordinate.
        if member.parent & 7 != 1 {
            return false;
        }
        let type_rid = (member.parent >> 3) as usize;
        scan.type_ref(type_rid) == Some(("System".to_string(), "Convert".to_string()))
    });
    cache.insert(rid, matches);
    matches
}

/// One FileDescriptorSet entry: field 1 (the file message), then the
/// varint length and the bytes.
fn set_entry(file: &[u8]) -> Vec<u8> {
    let mut out = vec![0x0a];
    let mut left = file.len() as u64;
    loop {
        if left >= 0x80 {
            out.push(((left & 0x7f) as u8) | 0x80);
            left >>= 7;
        } else {
            out.push(left as u8);
            break;
        }
    }
    out.extend_from_slice(file);
    out
}

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let max_snapshot_bytes =
        opt_i64(args, "max_snapshot_bytes", DEFAULT_MAX_SNAPSHOT_BYTES, 1, i64::MAX)?;
    let max_representation_bound = opt_i64(
        args,
        "max_metadata_representation_bytes",
        DEFAULT_MAX_REPRESENTATION_BYTES,
        1,
        i64::MAX,
    )?;
    let max_descriptor_bytes = opt_i64(
        args,
        "max_descriptor_bytes",
        DEFAULT_MAX_DESCRIPTOR_BYTES,
        1,
        MAX_DESCRIPTOR_BYTES_LIMIT,
    )?;
    let max_descriptor_depth = opt_i64(
        args,
        "max_descriptor_depth",
        DEFAULT_MAX_DESCRIPTOR_DEPTH,
        1,
        MAX_DESCRIPTOR_DEPTH_LIMIT,
    )?;

    let bytes = crate::plist::read_bytes(&path, max_snapshot_bytes as usize)?;
    let scan = CilScan::parse(&bytes).map_err(|error| {
        if bytes.get(0..2) == Some(b"MZ") {
            "The file is not a managed assembly with a CLI header".to_string()
        } else {
            error
        }
    })?;
    let image = crate::cil::image::Image::parse(bytes.clone())?;
    let owners = scan.method_owners();
    // The upstream reader counts malformed TypeDef member lists as issues;
    // a MethodDef row the owner ranges do not attribute is this scanner's
    // equivalent.
    let member_list_issues = owners.iter().filter(|owner| owner.is_none()).count();

    // The well-known bundle: decode and parse each embedded encoding once.
    let mut well_known: HashMap<String, (Vec<u8>, ProtoFile)> = HashMap::new();
    for (name, encoded) in WELL_KNOWN_BUNDLE {
        let decoded = base64_decode_strict(encoded)
            .ok_or_else(|| format!("The embedded well-known file {name} is not base64."))?;
        let (file, _) = parse_file(&decoded, None)
            .map_err(|_| format!("The embedded well-known file {name} is not a FileDescriptorProto."))?;
        well_known.insert(name.to_string(), (decoded.to_vec(), file));
    }

    let max_base64 = (max_descriptor_bytes * 4 + 2) / 3 + 4;
    let mut recovered: Vec<RecoveredEntry> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut rejected: Vec<Json> = Vec::new();
    let mut static_constructors: i64 = 0;
    let mut decode_sites: i64 = 0;
    let mut unreadable: i64 = 0;
    let mut duplicates: i64 = 0;
    let mut conflicting_duplicates: i64 = 0;
    let mut descriptor_bytes: i64 = 0;
    let mut representation = scan.table_stream_bytes() as i64;
    let mut from_base64: HashMap<usize, bool> = HashMap::new();

    let method_count = scan.row_count(METHOD_DEF_TABLE);
    for rid in 1..=method_count {
        let Some(method) = scan.method_def(rid) else {
            continue;
        };
        if method.name != ".cctor" {
            continue;
        }
        static_constructors += 1;
        if method.rva == 0 || native_implementation(method.impl_flags, method.flags) {
            continue;
        }
        let owner = owners
            .get(rid - 1)
            .and_then(|owner| owner.clone())
            .unwrap_or_else(|| "(no declaring type)".to_string());
        let method_token = format!("0x{:08x}", 0x0600_0000u32 | rid as u32);
        let body = match crate::cil::decode::decode(&image, method.rva) {
            Ok(body) => body,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        representation += body.header.code_size as i64;
        if representation > max_representation_bound {
            return Err(representation_message(max_representation_bound));
        }

        let mut admit = Admit {
            recovered: &mut recovered,
            index: &mut index,
            rejected: &mut rejected,
            descriptor_bytes: &mut descriptor_bytes,
            max_descriptor_bytes,
            max_descriptor_depth,
            max_representation: max_representation_bound,
            representation,
            duplicates: 0,
            conflicting_duplicates: 0,
        };

        let mut literals: Vec<String> = Vec::new();
        let mut literal_chars = 0usize;
        for instruction in &body.instructions {
            if instruction.mnemonic == "ldstr" {
                let Some(text) = scan.us_string(instruction.value as u32) else {
                    continue;
                };
                literal_chars += text.encode_utf16().count();
                if literal_chars as i64 > max_base64 {
                    return Err(format!(
                        "A static constructor's literals exceed what max_descriptor_bytes={max_descriptor_bytes} can decode"
                    ));
                }
                literals.push(text);
            } else if matches!(instruction.mnemonic, "call" | "callvirt") {
                if !is_from_base64(&scan, instruction.value as u32, &mut from_base64) {
                    continue;
                }
                decode_sites += 1;
                let text = literals.concat();
                let site_type = owner.clone();
                let site_token = method_token.clone();
                if let Err(limit) = admit.admit(&text, &site_type, &site_token) {
                    // The limit propagates out of the whole call.
                    drop(admit);
                    return Err(limit);
                }
                literals.clear();
                literal_chars = 0;
            }
        }
        representation = admit.representation;
        duplicates += admit.duplicates;
        conflicting_duplicates += admit.conflicting_duplicates;
        drop(admit);

        if !body.diagnostics.is_empty() {
            unreadable += 1;
        }
    }

    // The dependency-ordered registry: post-order depth-first over the
    // recovered files, bundling well-known dependencies the upstream SDK
    // carries, and collecting the imports neither side holds.
    let mut ordered: Vec<(Json, Vec<u8>)> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    let seeds: Vec<String> = recovered.iter().map(|entry| entry.name.clone()).collect();
    for seed in &seeds {
        visit(seed, &recovered, &well_known, &mut visited, &mut missing, &mut ordered);
    }

    let descriptor_set = if ordered.is_empty() {
        Null
    } else {
        let mut set: Vec<u8> = Vec::new();
        for (_, file) in &ordered {
            set.extend_from_slice(&set_entry(file));
        }
        obj(vec![
            ("bytes", n_u64(set.len() as u64)),
            ("sha256", s(&crate::plist::sha256(&set))),
            ("base64", s(&crate::plist::encode_base64(&set))),
        ])
    };

    let mut limitations: Vec<String> = Vec::new();
    let mut omissions = 0usize;
    if recovered.is_empty() {
        limitations.push(
            "No static constructor passes literal strings to System.Convert.FromBase64String as a FileDescriptorProto; descriptors may be absent, obfuscated or built at run time.".into(),
        );
    }
    if !rejected.is_empty() {
        limitations.push(format!(
            "{} FromBase64String site(s) do not decode to a FileDescriptorProto and are listed as rejected.",
            rejected.len()
        ));
    }
    if member_list_issues > 0 {
        limitations.push(format!(
            "{member_list_issues} TypeDef member list(s) are malformed; static constructors they cover may be attributed to no type."
        ));
        omissions += 1;
    }
    if unreadable > 0 {
        limitations.push(format!(
            "{unreadable} static constructor(s) could not be decoded and were not searched."
        ));
        omissions += 1;
    }
    if duplicates > 0 {
        limitations.push(format!(
            "{duplicates} descriptor(s) repeat an earlier file name; only the first is listed."
        ));
    }
    if conflicting_duplicates > 0 {
        limitations.push(format!(
            "{conflicting_duplicates} descriptor(s) repeat an earlier file name with different bytes; only the first is listed."
        ));
        omissions += 1;
    }
    if !missing.is_empty() {
        limitations.push(format!(
            "{} imported file(s) were neither recovered nor bundled; a registry built from the set lacks them.",
            missing.len()
        ));
        omissions += 1;
    }

    let descriptors: Vec<Json> = ordered.into_iter().map(|(summary, _)| summary).collect();
    Ok(obj(vec![
        (
            "artifact",
            obj(vec![
                ("path", s(&path)),
                ("sha256", s(&crate::plist::sha256(&bytes))),
                ("bytes", n_u64(bytes.len() as u64)),
            ]),
        ),
        ("descriptors", Arr(descriptors)),
        ("descriptor_set", descriptor_set),
        ("missing_dependencies", strings(&missing.into_iter().collect::<Vec<String>>())),
        ("rejected", Arr(rejected)),
        (
            "coverage",
            obj(vec![
                (
                    "status",
                    s(if omissions == 0 { "complete" } else { "partial" }),
                ),
                ("static_constructors", n_u64(static_constructors as u64)),
                ("decode_sites", n_u64(decode_sites as u64)),
            ]),
        ),
        ("limitations", strings(&limitations)),
    ]))
}

/// The upstream visit: mark, recurse into the dependencies, then append the
/// file itself — dependencies before dependents. A dependency that is
/// neither recovered nor bundled is missing; the well-known encodings the
/// upstream SDK carries are trusted and appended as they are.
fn visit(
    file: &str,
    recovered: &[RecoveredEntry],
    well_known: &HashMap<String, (Vec<u8>, ProtoFile)>,
    visited: &mut HashSet<String>,
    missing: &mut BTreeSet<String>,
    ordered: &mut Vec<(Json, Vec<u8>)>,
) {
    if !visited.insert(file.to_string()) {
        return;
    }
    let own = recovered.iter().find(|entry| entry.name == file);
    let dependencies: Vec<String> = match own {
        Some(entry) => entry.file.dependencies.clone(),
        None => match well_known.get(file) {
            Some((_, bundled)) => bundled.dependencies.clone(),
            None => {
                missing.insert(file.to_string());
                return;
            }
        },
    };
    for dependency in &dependencies {
        visit(dependency, recovered, well_known, visited, missing, ordered);
    }
    match own {
        Some(entry) => ordered.push((entry.summary.clone(), entry.bytes.clone())),
        None => {
            let (encoded, bundled) = &well_known[file];
            ordered.push((summarize(bundled, encoded, "", "", "well-known"), encoded.clone()));
        }
    }
}

/// The message ids the descriptor shape walk addresses, sorted by the message
/// type name they carry. The upstream nestedSchemaOf derives exactly these
/// edges from the SDK's schemas: a field whose kind is a message or a list
/// of messages is a child edge keyed by its field number.
const M_FILE_DESCRIPTOR_PROTO: usize = 28;

/// For each message id, its (field number, child id) edges, sorted by field
/// number. Indexing this table is the whole nested-schema lookup.
static MESSAGE_CHILDREN: &[&[(u64, usize)]] = &[
    &[], // google.protobuf.Any
    &[
        (2, 38), // google.protobuf.Api -> google.protobuf.Method
        (3, 44), // google.protobuf.Api -> google.protobuf.Option
        (5, 49), // google.protobuf.Api -> google.protobuf.SourceContext
        (6, 41), // google.protobuf.Api -> google.protobuf.Mixin
    ],
    &[], // google.protobuf.BoolValue
    &[], // google.protobuf.BytesValue
    &[
        (2, 23), // google.protobuf.DescriptorProto -> google.protobuf.FieldDescriptorProto
        (3, 4), // google.protobuf.DescriptorProto -> google.protobuf.DescriptorProto
        (4, 11), // google.protobuf.DescriptorProto -> google.protobuf.EnumDescriptorProto
        (5, 5), // google.protobuf.DescriptorProto -> google.protobuf.DescriptorProto.ExtensionRange
        (6, 23), // google.protobuf.DescriptorProto -> google.protobuf.FieldDescriptorProto
        (7, 37), // google.protobuf.DescriptorProto -> google.protobuf.MessageOptions
        (8, 42), // google.protobuf.DescriptorProto -> google.protobuf.OneofDescriptorProto
        (9, 6), // google.protobuf.DescriptorProto -> google.protobuf.DescriptorProto.ReservedRange
    ],
    &[
        (3, 17), // google.protobuf.DescriptorProto.ExtensionRange -> google.protobuf.ExtensionRangeOptions
    ],
    &[], // google.protobuf.DescriptorProto.ReservedRange
    &[], // google.protobuf.DoubleValue
    &[], // google.protobuf.Duration
    &[], // google.protobuf.Empty
    &[
        (2, 14), // google.protobuf.Enum -> google.protobuf.EnumValue
        (3, 44), // google.protobuf.Enum -> google.protobuf.Option
        (4, 49), // google.protobuf.Enum -> google.protobuf.SourceContext
    ],
    &[
        (2, 15), // google.protobuf.EnumDescriptorProto -> google.protobuf.EnumValueDescriptorProto
        (3, 13), // google.protobuf.EnumDescriptorProto -> google.protobuf.EnumOptions
        (4, 12), // google.protobuf.EnumDescriptorProto -> google.protobuf.EnumDescriptorProto.EnumReservedRange
    ],
    &[], // google.protobuf.EnumDescriptorProto.EnumReservedRange
    &[
        (7, 19), // google.protobuf.EnumOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.EnumOptions -> google.protobuf.UninterpretedOption
    ],
    &[
        (3, 44), // google.protobuf.EnumValue -> google.protobuf.Option
    ],
    &[
        (3, 16), // google.protobuf.EnumValueDescriptorProto -> google.protobuf.EnumValueOptions
    ],
    &[
        (2, 19), // google.protobuf.EnumValueOptions -> google.protobuf.FeatureSet
        (4, 27), // google.protobuf.EnumValueOptions -> google.protobuf.FieldOptions.FeatureSupport
        (999, 56), // google.protobuf.EnumValueOptions -> google.protobuf.UninterpretedOption
    ],
    &[
        (2, 18), // google.protobuf.ExtensionRangeOptions -> google.protobuf.ExtensionRangeOptions.Declaration
        (50, 19), // google.protobuf.ExtensionRangeOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.ExtensionRangeOptions -> google.protobuf.UninterpretedOption
    ],
    &[], // google.protobuf.ExtensionRangeOptions.Declaration
    &[], // google.protobuf.FeatureSet
    &[
        (1, 21), // google.protobuf.FeatureSetDefaults -> google.protobuf.FeatureSetDefaults.FeatureSetEditionDefault
    ],
    &[
        (4, 19), // google.protobuf.FeatureSetDefaults.FeatureSetEditionDefault -> google.protobuf.FeatureSet
        (5, 19), // google.protobuf.FeatureSetDefaults.FeatureSetEditionDefault -> google.protobuf.FeatureSet
    ],
    &[
        (9, 44), // google.protobuf.Field -> google.protobuf.Option
    ],
    &[
        (8, 25), // google.protobuf.FieldDescriptorProto -> google.protobuf.FieldOptions
    ],
    &[], // google.protobuf.FieldMask
    &[
        (20, 26), // google.protobuf.FieldOptions -> google.protobuf.FieldOptions.EditionDefault
        (21, 19), // google.protobuf.FieldOptions -> google.protobuf.FeatureSet
        (22, 27), // google.protobuf.FieldOptions -> google.protobuf.FieldOptions.FeatureSupport
        (999, 56), // google.protobuf.FieldOptions -> google.protobuf.UninterpretedOption
    ],
    &[], // google.protobuf.FieldOptions.EditionDefault
    &[], // google.protobuf.FieldOptions.FeatureSupport
    &[
        (4, 4), // google.protobuf.FileDescriptorProto -> google.protobuf.DescriptorProto
        (5, 11), // google.protobuf.FileDescriptorProto -> google.protobuf.EnumDescriptorProto
        (6, 45), // google.protobuf.FileDescriptorProto -> google.protobuf.ServiceDescriptorProto
        (7, 23), // google.protobuf.FileDescriptorProto -> google.protobuf.FieldDescriptorProto
        (8, 30), // google.protobuf.FileDescriptorProto -> google.protobuf.FileOptions
        (9, 47), // google.protobuf.FileDescriptorProto -> google.protobuf.SourceCodeInfo
    ],
    &[
        (1, 28), // google.protobuf.FileDescriptorSet -> google.protobuf.FileDescriptorProto
    ],
    &[
        (50, 19), // google.protobuf.FileOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.FileOptions -> google.protobuf.UninterpretedOption
    ],
    &[], // google.protobuf.FloatValue
    &[
        (1, 33), // google.protobuf.GeneratedCodeInfo -> google.protobuf.GeneratedCodeInfo.Annotation
    ],
    &[], // google.protobuf.GeneratedCodeInfo.Annotation
    &[], // google.protobuf.Int32Value
    &[], // google.protobuf.Int64Value
    &[
        (1, 58), // google.protobuf.ListValue -> google.protobuf.Value
    ],
    &[
        (12, 19), // google.protobuf.MessageOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.MessageOptions -> google.protobuf.UninterpretedOption
    ],
    &[
        (6, 44), // google.protobuf.Method -> google.protobuf.Option
    ],
    &[
        (4, 40), // google.protobuf.MethodDescriptorProto -> google.protobuf.MethodOptions
    ],
    &[
        (35, 19), // google.protobuf.MethodOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.MethodOptions -> google.protobuf.UninterpretedOption
    ],
    &[], // google.protobuf.Mixin
    &[
        (2, 43), // google.protobuf.OneofDescriptorProto -> google.protobuf.OneofOptions
    ],
    &[
        (1, 19), // google.protobuf.OneofOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.OneofOptions -> google.protobuf.UninterpretedOption
    ],
    &[
        (2, 0), // google.protobuf.Option -> google.protobuf.Any
    ],
    &[
        (2, 39), // google.protobuf.ServiceDescriptorProto -> google.protobuf.MethodDescriptorProto
        (3, 46), // google.protobuf.ServiceDescriptorProto -> google.protobuf.ServiceOptions
    ],
    &[
        (34, 19), // google.protobuf.ServiceOptions -> google.protobuf.FeatureSet
        (999, 56), // google.protobuf.ServiceOptions -> google.protobuf.UninterpretedOption
    ],
    &[
        (1, 48), // google.protobuf.SourceCodeInfo -> google.protobuf.SourceCodeInfo.Location
    ],
    &[], // google.protobuf.SourceCodeInfo.Location
    &[], // google.protobuf.SourceContext
    &[], // google.protobuf.StringValue
    &[], // google.protobuf.Struct
    &[], // google.protobuf.Timestamp
    &[
        (2, 22), // google.protobuf.Type -> google.protobuf.Field
        (4, 44), // google.protobuf.Type -> google.protobuf.Option
        (5, 49), // google.protobuf.Type -> google.protobuf.SourceContext
    ],
    &[], // google.protobuf.UInt32Value
    &[], // google.protobuf.UInt64Value
    &[
        (2, 57), // google.protobuf.UninterpretedOption -> google.protobuf.UninterpretedOption.NamePart
    ],
    &[], // google.protobuf.UninterpretedOption.NamePart
    &[
        (5, 51), // google.protobuf.Value -> google.protobuf.Struct
        (6, 36), // google.protobuf.Value -> google.protobuf.ListValue
    ],
    &[
        (3, 62), // google.protobuf.compiler.CodeGeneratorRequest -> google.protobuf.compiler.Version
        (15, 28), // google.protobuf.compiler.CodeGeneratorRequest -> google.protobuf.FileDescriptorProto
        (17, 28), // google.protobuf.compiler.CodeGeneratorRequest -> google.protobuf.FileDescriptorProto
    ],
    &[
        (15, 61), // google.protobuf.compiler.CodeGeneratorResponse -> google.protobuf.compiler.CodeGeneratorResponse.File
    ],
    &[
        (16, 32), // google.protobuf.compiler.CodeGeneratorResponse.File -> google.protobuf.GeneratedCodeInfo
    ],
    &[], // google.protobuf.compiler.Version
    &[], // pb.CppFeatures
    &[], // pb.GoFeatures
    &[], // pb.JavaFeatures
];

/// The well-known FileDescriptorProto encodings the upstream reader bundles
/// from @bufbuild/protobuf/wkt, as standard base64. Each entry is the exact
/// `toBinary(FileDescriptorProtoSchema, proto)` encoding of the SDK's own
/// well-known file descriptor, so a dependency on a bundled file resolves to
/// the same bytes the upstream registry would emit.
const WELL_KNOWN_BUNDLE: &[(&str, &str)] = &[
    ("google/protobuf/any.proto",
        "Chlnb29nbGUvcHJvdG9idWYvYW55LnByb3RvEg9nb29nbGUucHJvdG9idWYiNgoDQW55EhkK\
        CHR5cGVfdXJsGAEgASgJUgd0eXBlVXJsEhQKBXZhbHVlGAIgASgMUgV2YWx1ZUJ2ChNjb20u\
        Z29vZ2xlLnByb3RvYnVmQghBbnlQcm90b1ABWixnb29nbGUuZ29sYW5nLm9yZy9wcm90b2J1\
        Zi90eXBlcy9rbm93bi9hbnlwYqICA0dQQqoCHkdvb2dsZS5Qcm90b2J1Zi5XZWxsS25vd25U\
        eXBlc2IGcHJvdG8z"),
    ("google/protobuf/api.proto",
        "Chlnb29nbGUvcHJvdG9idWYvYXBpLnByb3RvEg9nb29nbGUucHJvdG9idWYaJGdvb2dsZS9w\
        cm90b2J1Zi9zb3VyY2VfY29udGV4dC5wcm90bxoaZ29vZ2xlL3Byb3RvYnVmL3R5cGUucHJv\
        dG8i2wIKA0FwaRISCgRuYW1lGAEgASgJUgRuYW1lEjEKB21ldGhvZHMYAiADKAsyFy5nb29n\
        bGUucHJvdG9idWYuTWV0aG9kUgdtZXRob2RzEjEKB29wdGlvbnMYAyADKAsyFy5nb29nbGUu\
        cHJvdG9idWYuT3B0aW9uUgdvcHRpb25zEhgKB3ZlcnNpb24YBCABKAlSB3ZlcnNpb24SRQoO\
        c291cmNlX2NvbnRleHQYBSABKAsyHi5nb29nbGUucHJvdG9idWYuU291cmNlQ29udGV4dFIN\
        c291cmNlQ29udGV4dBIuCgZtaXhpbnMYBiADKAsyFi5nb29nbGUucHJvdG9idWYuTWl4aW5S\
        Bm1peGlucxIvCgZzeW50YXgYByABKA4yFy5nb29nbGUucHJvdG9idWYuU3ludGF4UgZzeW50\
        YXgSGAoHZWRpdGlvbhgIIAEoCVIHZWRpdGlvbiLUAgoGTWV0aG9kEhIKBG5hbWUYASABKAlS\
        BG5hbWUSKAoQcmVxdWVzdF90eXBlX3VybBgCIAEoCVIOcmVxdWVzdFR5cGVVcmwSKwoRcmVx\
        dWVzdF9zdHJlYW1pbmcYAyABKAhSEHJlcXVlc3RTdHJlYW1pbmcSKgoRcmVzcG9uc2VfdHlw\
        ZV91cmwYBCABKAlSD3Jlc3BvbnNlVHlwZVVybBItChJyZXNwb25zZV9zdHJlYW1pbmcYBSAB\
        KAhSEXJlc3BvbnNlU3RyZWFtaW5nEjEKB29wdGlvbnMYBiADKAsyFy5nb29nbGUucHJvdG9i\
        dWYuT3B0aW9uUgdvcHRpb25zEjMKBnN5bnRheBgHIAEoDjIXLmdvb2dsZS5wcm90b2J1Zi5T\
        eW50YXhCAhgBUgZzeW50YXgSHAoHZWRpdGlvbhgIIAEoCUICGAFSB2VkaXRpb24iLwoFTWl4\
        aW4SEgoEbmFtZRgBIAEoCVIEbmFtZRISCgRyb290GAIgASgJUgRyb290QnYKE2NvbS5nb29n\
        bGUucHJvdG9idWZCCEFwaVByb3RvUAFaLGdvb2dsZS5nb2xhbmcub3JnL3Byb3RvYnVmL3R5\
        cGVzL2tub3duL2FwaXBiogIDR1BCqgIeR29vZ2xlLlByb3RvYnVmLldlbGxLbm93blR5cGVz\
        YgZwcm90bzM="),
    ("google/protobuf/compiler/plugin.proto",
        "CiVnb29nbGUvcHJvdG9idWYvY29tcGlsZXIvcGx1Z2luLnByb3RvEhhnb29nbGUucHJvdG9i\
        dWYuY29tcGlsZXIaIGdvb2dsZS9wcm90b2J1Zi9kZXNjcmlwdG9yLnByb3RvImMKB1ZlcnNp\
        b24SFAoFbWFqb3IYASABKAVSBW1ham9yEhQKBW1pbm9yGAIgASgFUgVtaW5vchIUCgVwYXRj\
        aBgDIAEoBVIFcGF0Y2gSFgoGc3VmZml4GAQgASgJUgZzdWZmaXgizwIKFENvZGVHZW5lcmF0\
        b3JSZXF1ZXN0EigKEGZpbGVfdG9fZ2VuZXJhdGUYASADKAlSDmZpbGVUb0dlbmVyYXRlEhwK\
        CXBhcmFtZXRlchgCIAEoCVIJcGFyYW1ldGVyEkMKCnByb3RvX2ZpbGUYDyADKAsyJC5nb29n\
        bGUucHJvdG9idWYuRmlsZURlc2NyaXB0b3JQcm90b1IJcHJvdG9GaWxlElwKF3NvdXJjZV9m\
        aWxlX2Rlc2NyaXB0b3JzGBEgAygLMiQuZ29vZ2xlLnByb3RvYnVmLkZpbGVEZXNjcmlwdG9y\
        UHJvdG9SFXNvdXJjZUZpbGVEZXNjcmlwdG9ycxJMChBjb21waWxlcl92ZXJzaW9uGAMgASgL\
        MiEuZ29vZ2xlLnByb3RvYnVmLmNvbXBpbGVyLlZlcnNpb25SD2NvbXBpbGVyVmVyc2lvbiKF\
        BAoVQ29kZUdlbmVyYXRvclJlc3BvbnNlEhQKBWVycm9yGAEgASgJUgVlcnJvchItChJzdXBw\
        b3J0ZWRfZmVhdHVyZXMYAiABKARSEXN1cHBvcnRlZEZlYXR1cmVzEicKD21pbmltdW1fZWRp\
        dGlvbhgDIAEoBVIObWluaW11bUVkaXRpb24SJwoPbWF4aW11bV9lZGl0aW9uGAQgASgFUg5t\
        YXhpbXVtRWRpdGlvbhJICgRmaWxlGA8gAygLMjQuZ29vZ2xlLnByb3RvYnVmLmNvbXBpbGVy\
        LkNvZGVHZW5lcmF0b3JSZXNwb25zZS5GaWxlUgRmaWxlGrEBCgRGaWxlEhIKBG5hbWUYASAB\
        KAlSBG5hbWUSJwoPaW5zZXJ0aW9uX3BvaW50GAIgASgJUg5pbnNlcnRpb25Qb2ludBIYCgdj\
        b250ZW50GA8gASgJUgdjb250ZW50ElIKE2dlbmVyYXRlZF9jb2RlX2luZm8YECABKAsyIi5n\
        b29nbGUucHJvdG9idWYuR2VuZXJhdGVkQ29kZUluZm9SEWdlbmVyYXRlZENvZGVJbmZvIlcK\
        B0ZlYXR1cmUSEAoMRkVBVFVSRV9OT05FEAASGwoXRkVBVFVSRV9QUk9UTzNfT1BUSU9OQUwQ\
        ARIdChlGRUFUVVJFX1NVUFBPUlRTX0VESVRJT05TEAJCcgocY29tLmdvb2dsZS5wcm90b2J1\
        Zi5jb21waWxlckIMUGx1Z2luUHJvdG9zWilnb29nbGUuZ29sYW5nLm9yZy9wcm90b2J1Zi90\
        eXBlcy9wbHVnaW5wYqoCGEdvb2dsZS5Qcm90b2J1Zi5Db21waWxlcg=="),
    ("google/protobuf/cpp_features.proto",
        "CiJnb29nbGUvcHJvdG9idWYvY3BwX2ZlYXR1cmVzLnByb3RvEgJwYhogZ29vZ2xlL3Byb3Rv\
        YnVmL2Rlc2NyaXB0b3IucHJvdG8i1gUKC0NwcEZlYXR1cmVzEo0CChJsZWdhY3lfY2xvc2Vk\
        X2VudW0YASABKAhC3gGIAQGYAQSYAQGiAQkSBHRydWUYhAeiAQoSBWZhbHNlGOcHsgG4AQjo\
        BxDoBxqvAVRoZSBsZWdhY3kgY2xvc2VkIGVudW0gYmVoYXZpb3IgaW4gQysrIGlzIGRlcHJl\
        Y2F0ZWQgYW5kIGlzIHNjaGVkdWxlZCB0byBiZSByZW1vdmVkIGluIGVkaXRpb24gMjAyNS4g\
        IFNlZSBodHRwOi8vcHJvdG9idWYuZGV2L3Byb2dyYW1taW5nLWd1aWRlcy9lbnVtLyNjcHAg\
        Zm9yIG1vcmUgaW5mb3JtYXRpb25SEGxlZ2FjeUNsb3NlZEVudW0SZgoLc3RyaW5nX3R5cGUY\
        AiABKA4yGi5wYi5DcHBGZWF0dXJlcy5TdHJpbmdUeXBlQimIAQGYAQSYAQGiAQsSBlNUUklO\
        RxiEB6IBCRIEVklFVxjpB7IBAwjoB1IKc3RyaW5nVHlwZRJkChplbnVtX25hbWVfdXNlc19z\
        dHJpbmdfdmlldxgDIAEoCEIoiAEBmAEGmAEBogEKEgVmYWxzZRiEB6IBCRIEdHJ1ZRjpB7IB\
        AwjpB1IWZW51bU5hbWVVc2VzU3RyaW5nVmlldxJgCg1yZXBlYXRlZF90eXBlGAQgASgOMhwu\
        cGIuQ3BwRmVhdHVyZXMuUmVwZWF0ZWRUeXBlQh2IAQGYAQSYAQGiAQsSBkxFR0FDWRiEB7IB\
        AwiPTlIMcmVwZWF0ZWRUeXBlIkUKClN0cmluZ1R5cGUSFwoTU1RSSU5HX1RZUEVfVU5LTk9X\
        ThAAEggKBFZJRVcQARIICgRDT1JEEAISCgoGU1RSSU5HEAMiQAoMUmVwZWF0ZWRUeXBlEhkK\
        FVJFUEVBVEVEX1RZUEVfVU5LTk9XThAAEgoKBkxFR0FDWRABEgkKBVBST1hZEAI6PwoDY3Bw\
        EhsuZ29vZ2xlLnByb3RvYnVmLkZlYXR1cmVTZXQY6AcgASgLMg8ucGIuQ3BwRmVhdHVyZXNS\
        A2NwcA=="),
    ("google/protobuf/descriptor.proto",
        "CiBnb29nbGUvcHJvdG9idWYvZGVzY3JpcHRvci5wcm90bxIPZ29vZ2xlLnByb3RvYnVmIlsK\
        EUZpbGVEZXNjcmlwdG9yU2V0EjgKBGZpbGUYASADKAsyJC5nb29nbGUucHJvdG9idWYuRmls\
        ZURlc2NyaXB0b3JQcm90b1IEZmlsZSoMCIDsyv8BEIHsyv8BIsUFChNGaWxlRGVzY3JpcHRv\
        clByb3RvEhIKBG5hbWUYASABKAlSBG5hbWUSGAoHcGFja2FnZRgCIAEoCVIHcGFja2FnZRIe\
        CgpkZXBlbmRlbmN5GAMgAygJUgpkZXBlbmRlbmN5EisKEXB1YmxpY19kZXBlbmRlbmN5GAog\
        AygFUhBwdWJsaWNEZXBlbmRlbmN5EicKD3dlYWtfZGVwZW5kZW5jeRgLIAMoBVIOd2Vha0Rl\
        cGVuZGVuY3kSKwoRb3B0aW9uX2RlcGVuZGVuY3kYDyADKAlSEG9wdGlvbkRlcGVuZGVuY3kS\
        QwoMbWVzc2FnZV90eXBlGAQgAygLMiAuZ29vZ2xlLnByb3RvYnVmLkRlc2NyaXB0b3JQcm90\
        b1ILbWVzc2FnZVR5cGUSQQoJZW51bV90eXBlGAUgAygLMiQuZ29vZ2xlLnByb3RvYnVmLkVu\
        dW1EZXNjcmlwdG9yUHJvdG9SCGVudW1UeXBlEkEKB3NlcnZpY2UYBiADKAsyJy5nb29nbGUu\
        cHJvdG9idWYuU2VydmljZURlc2NyaXB0b3JQcm90b1IHc2VydmljZRJDCglleHRlbnNpb24Y\
        ByADKAsyJS5nb29nbGUucHJvdG9idWYuRmllbGREZXNjcmlwdG9yUHJvdG9SCWV4dGVuc2lv\
        bhI2CgdvcHRpb25zGAggASgLMhwuZ29vZ2xlLnByb3RvYnVmLkZpbGVPcHRpb25zUgdvcHRp\
        b25zEkkKEHNvdXJjZV9jb2RlX2luZm8YCSABKAsyHy5nb29nbGUucHJvdG9idWYuU291cmNl\
        Q29kZUluZm9SDnNvdXJjZUNvZGVJbmZvEhYKBnN5bnRheBgMIAEoCVIGc3ludGF4EjIKB2Vk\
        aXRpb24YDiABKA4yGC5nb29nbGUucHJvdG9idWYuRWRpdGlvblIHZWRpdGlvbiL8BgoPRGVz\
        Y3JpcHRvclByb3RvEhIKBG5hbWUYASABKAlSBG5hbWUSOwoFZmllbGQYAiADKAsyJS5nb29n\
        bGUucHJvdG9idWYuRmllbGREZXNjcmlwdG9yUHJvdG9SBWZpZWxkEkMKCWV4dGVuc2lvbhgG\
        IAMoCzIlLmdvb2dsZS5wcm90b2J1Zi5GaWVsZERlc2NyaXB0b3JQcm90b1IJZXh0ZW5zaW9u\
        EkEKC25lc3RlZF90eXBlGAMgAygLMiAuZ29vZ2xlLnByb3RvYnVmLkRlc2NyaXB0b3JQcm90\
        b1IKbmVzdGVkVHlwZRJBCgllbnVtX3R5cGUYBCADKAsyJC5nb29nbGUucHJvdG9idWYuRW51\
        bURlc2NyaXB0b3JQcm90b1IIZW51bVR5cGUSWAoPZXh0ZW5zaW9uX3JhbmdlGAUgAygLMi8u\
        Z29vZ2xlLnByb3RvYnVmLkRlc2NyaXB0b3JQcm90by5FeHRlbnNpb25SYW5nZVIOZXh0ZW5z\
        aW9uUmFuZ2USRAoKb25lb2ZfZGVjbBgIIAMoCzIlLmdvb2dsZS5wcm90b2J1Zi5PbmVvZkRl\
        c2NyaXB0b3JQcm90b1IJb25lb2ZEZWNsEjkKB29wdGlvbnMYByABKAsyHy5nb29nbGUucHJv\
        dG9idWYuTWVzc2FnZU9wdGlvbnNSB29wdGlvbnMSVQoOcmVzZXJ2ZWRfcmFuZ2UYCSADKAsy\
        Li5nb29nbGUucHJvdG9idWYuRGVzY3JpcHRvclByb3RvLlJlc2VydmVkUmFuZ2VSDXJlc2Vy\
        dmVkUmFuZ2USIwoNcmVzZXJ2ZWRfbmFtZRgKIAMoCVIMcmVzZXJ2ZWROYW1lEkEKCnZpc2li\
        aWxpdHkYCyABKA4yIS5nb29nbGUucHJvdG9idWYuU3ltYm9sVmlzaWJpbGl0eVIKdmlzaWJp\
        bGl0eRp6Cg5FeHRlbnNpb25SYW5nZRIUCgVzdGFydBgBIAEoBVIFc3RhcnQSEAoDZW5kGAIg\
        ASgFUgNlbmQSQAoHb3B0aW9ucxgDIAEoCzImLmdvb2dsZS5wcm90b2J1Zi5FeHRlbnNpb25S\
        YW5nZU9wdGlvbnNSB29wdGlvbnMaNwoNUmVzZXJ2ZWRSYW5nZRIUCgVzdGFydBgBIAEoBVIF\
        c3RhcnQSEAoDZW5kGAIgASgFUgNlbmQizgQKFUV4dGVuc2lvblJhbmdlT3B0aW9ucxJYChR1\
        bmludGVycHJldGVkX29wdGlvbhjnByADKAsyJC5nb29nbGUucHJvdG9idWYuVW5pbnRlcnBy\
        ZXRlZE9wdGlvblITdW5pbnRlcnByZXRlZE9wdGlvbhJZCgtkZWNsYXJhdGlvbhgCIAMoCzIy\
        Lmdvb2dsZS5wcm90b2J1Zi5FeHRlbnNpb25SYW5nZU9wdGlvbnMuRGVjbGFyYXRpb25CA4gB\
        AlILZGVjbGFyYXRpb24SNwoIZmVhdHVyZXMYMiABKAsyGy5nb29nbGUucHJvdG9idWYuRmVh\
        dHVyZVNldFIIZmVhdHVyZXMSbQoMdmVyaWZpY2F0aW9uGAMgASgOMjguZ29vZ2xlLnByb3Rv\
        YnVmLkV4dGVuc2lvblJhbmdlT3B0aW9ucy5WZXJpZmljYXRpb25TdGF0ZToKVU5WRVJJRklF\
        REIDiAECUgx2ZXJpZmljYXRpb24ajgEKC0RlY2xhcmF0aW9uEhYKBm51bWJlchgBIAEoBVIG\
        bnVtYmVyEhsKCWZ1bGxfbmFtZRgCIAEoCVIIZnVsbE5hbWUSEgoEdHlwZRgDIAEoCVIEdHlw\
        ZRIaCghyZXNlcnZlZBgFIAEoCFIIcmVzZXJ2ZWQSGgoIcmVwZWF0ZWQYBiABKAhSCHJlcGVh\
        dGVkIjQKEVZlcmlmaWNhdGlvblN0YXRlEg8KC0RFQ0xBUkFUSU9OEAASDgoKVU5WRVJJRklF\
        RBABKgYI3gcQ5wcqCQjoBxCAgICAAiLBBgoURmllbGREZXNjcmlwdG9yUHJvdG8SEgoEbmFt\
        ZRgBIAEoCVIEbmFtZRIWCgZudW1iZXIYAyABKAVSBm51bWJlchJBCgVsYWJlbBgEIAEoDjIr\
        Lmdvb2dsZS5wcm90b2J1Zi5GaWVsZERlc2NyaXB0b3JQcm90by5MYWJlbFIFbGFiZWwSPgoE\
        dHlwZRgFIAEoDjIqLmdvb2dsZS5wcm90b2J1Zi5GaWVsZERlc2NyaXB0b3JQcm90by5UeXBl\
        UgR0eXBlEhsKCXR5cGVfbmFtZRgGIAEoCVIIdHlwZU5hbWUSGgoIZXh0ZW5kZWUYAiABKAlS\
        CGV4dGVuZGVlEiMKDWRlZmF1bHRfdmFsdWUYByABKAlSDGRlZmF1bHRWYWx1ZRIfCgtvbmVv\
        Zl9pbmRleBgJIAEoBVIKb25lb2ZJbmRleBIbCglqc29uX25hbWUYCiABKAlSCGpzb25OYW1l\
        EjcKB29wdGlvbnMYCCABKAsyHS5nb29nbGUucHJvdG9idWYuRmllbGRPcHRpb25zUgdvcHRp\
        b25zEicKD3Byb3RvM19vcHRpb25hbBgRIAEoCFIOcHJvdG8zT3B0aW9uYWwitgIKBFR5cGUS\
        DwoLVFlQRV9ET1VCTEUQARIOCgpUWVBFX0ZMT0FUEAISDgoKVFlQRV9JTlQ2NBADEg8KC1RZ\
        UEVfVUlOVDY0EAQSDgoKVFlQRV9JTlQzMhAFEhAKDFRZUEVfRklYRUQ2NBAGEhAKDFRZUEVf\
        RklYRUQzMhAHEg0KCVRZUEVfQk9PTBAIEg8KC1RZUEVfU1RSSU5HEAkSDgoKVFlQRV9HUk9V\
        UBAKEhAKDFRZUEVfTUVTU0FHRRALEg4KClRZUEVfQllURVMQDBIPCgtUWVBFX1VJTlQzMhAN\
        Eg0KCVRZUEVfRU5VTRAOEhEKDVRZUEVfU0ZJWEVEMzIQDxIRCg1UWVBFX1NGSVhFRDY0EBAS\
        DwoLVFlQRV9TSU5UMzIQERIPCgtUWVBFX1NJTlQ2NBASIkMKBUxhYmVsEhIKDkxBQkVMX09Q\
        VElPTkFMEAESEgoOTEFCRUxfUkVQRUFURUQQAxISCg5MQUJFTF9SRVFVSVJFRBACImMKFE9u\
        ZW9mRGVzY3JpcHRvclByb3RvEhIKBG5hbWUYASABKAlSBG5hbWUSNwoHb3B0aW9ucxgCIAEo\
        CzIdLmdvb2dsZS5wcm90b2J1Zi5PbmVvZk9wdGlvbnNSB29wdGlvbnMipgMKE0VudW1EZXNj\
        cmlwdG9yUHJvdG8SEgoEbmFtZRgBIAEoCVIEbmFtZRI/CgV2YWx1ZRgCIAMoCzIpLmdvb2ds\
        ZS5wcm90b2J1Zi5FbnVtVmFsdWVEZXNjcmlwdG9yUHJvdG9SBXZhbHVlEjYKB29wdGlvbnMY\
        AyABKAsyHC5nb29nbGUucHJvdG9idWYuRW51bU9wdGlvbnNSB29wdGlvbnMSXQoOcmVzZXJ2\
        ZWRfcmFuZ2UYBCADKAsyNi5nb29nbGUucHJvdG9idWYuRW51bURlc2NyaXB0b3JQcm90by5F\
        bnVtUmVzZXJ2ZWRSYW5nZVINcmVzZXJ2ZWRSYW5nZRIjCg1yZXNlcnZlZF9uYW1lGAUgAygJ\
        UgxyZXNlcnZlZE5hbWUSQQoKdmlzaWJpbGl0eRgGIAEoDjIhLmdvb2dsZS5wcm90b2J1Zi5T\
        eW1ib2xWaXNpYmlsaXR5Ugp2aXNpYmlsaXR5GjsKEUVudW1SZXNlcnZlZFJhbmdlEhQKBXN0\
        YXJ0GAEgASgFUgVzdGFydBIQCgNlbmQYAiABKAVSA2VuZCKDAQoYRW51bVZhbHVlRGVzY3Jp\
        cHRvclByb3RvEhIKBG5hbWUYASABKAlSBG5hbWUSFgoGbnVtYmVyGAIgASgFUgZudW1iZXIS\
        OwoHb3B0aW9ucxgDIAEoCzIhLmdvb2dsZS5wcm90b2J1Zi5FbnVtVmFsdWVPcHRpb25zUgdv\
        cHRpb25zIqcBChZTZXJ2aWNlRGVzY3JpcHRvclByb3RvEhIKBG5hbWUYASABKAlSBG5hbWUS\
        PgoGbWV0aG9kGAIgAygLMiYuZ29vZ2xlLnByb3RvYnVmLk1ldGhvZERlc2NyaXB0b3JQcm90\
        b1IGbWV0aG9kEjkKB29wdGlvbnMYAyABKAsyHy5nb29nbGUucHJvdG9idWYuU2VydmljZU9w\
        dGlvbnNSB29wdGlvbnMiiQIKFU1ldGhvZERlc2NyaXB0b3JQcm90bxISCgRuYW1lGAEgASgJ\
        UgRuYW1lEh0KCmlucHV0X3R5cGUYAiABKAlSCWlucHV0VHlwZRIfCgtvdXRwdXRfdHlwZRgD\
        IAEoCVIKb3V0cHV0VHlwZRI4CgdvcHRpb25zGAQgASgLMh4uZ29vZ2xlLnByb3RvYnVmLk1l\
        dGhvZE9wdGlvbnNSB29wdGlvbnMSMAoQY2xpZW50X3N0cmVhbWluZxgFIAEoCDoFZmFsc2VS\
        D2NsaWVudFN0cmVhbWluZxIwChBzZXJ2ZXJfc3RyZWFtaW5nGAYgASgIOgVmYWxzZVIPc2Vy\
        dmVyU3RyZWFtaW5nIpcJCgtGaWxlT3B0aW9ucxIhCgxqYXZhX3BhY2thZ2UYASABKAlSC2ph\
        dmFQYWNrYWdlEjAKFGphdmFfb3V0ZXJfY2xhc3NuYW1lGAggASgJUhJqYXZhT3V0ZXJDbGFz\
        c25hbWUSNwoTamF2YV9tdWx0aXBsZV9maWxlcxgKIAEoCDoFZmFsc2VCAFIRamF2YU11bHRp\
        cGxlRmlsZXMSRAodamF2YV9nZW5lcmF0ZV9lcXVhbHNfYW5kX2hhc2gYFCABKAhCAhgBUhlq\
        YXZhR2VuZXJhdGVFcXVhbHNBbmRIYXNoEjoKFmphdmFfc3RyaW5nX2NoZWNrX3V0ZjgYGyAB\
        KAg6BWZhbHNlUhNqYXZhU3RyaW5nQ2hlY2tVdGY4ElMKDG9wdGltaXplX2ZvchgJIAEoDjIp\
        Lmdvb2dsZS5wcm90b2J1Zi5GaWxlT3B0aW9ucy5PcHRpbWl6ZU1vZGU6BVNQRUVEUgtvcHRp\
        bWl6ZUZvchIdCgpnb19wYWNrYWdlGAsgASgJUglnb1BhY2thZ2USNQoTY2NfZ2VuZXJpY19z\
        ZXJ2aWNlcxgQIAEoCDoFZmFsc2VSEWNjR2VuZXJpY1NlcnZpY2VzEjkKFWphdmFfZ2VuZXJp\
        Y19zZXJ2aWNlcxgRIAEoCDoFZmFsc2VSE2phdmFHZW5lcmljU2VydmljZXMSNQoTcHlfZ2Vu\
        ZXJpY19zZXJ2aWNlcxgSIAEoCDoFZmFsc2VSEXB5R2VuZXJpY1NlcnZpY2VzEiUKCmRlcHJl\
        Y2F0ZWQYFyABKAg6BWZhbHNlUgpkZXByZWNhdGVkEjAKEGNjX2VuYWJsZV9hcmVuYXMYHyAB\
        KAg6BHRydWVCAFIOY2NFbmFibGVBcmVuYXMSKgoRb2JqY19jbGFzc19wcmVmaXgYJCABKAlS\
        D29iamNDbGFzc1ByZWZpeBIpChBjc2hhcnBfbmFtZXNwYWNlGCUgASgJUg9jc2hhcnBOYW1l\
        c3BhY2USIQoMc3dpZnRfcHJlZml4GCcgASgJUgtzd2lmdFByZWZpeBIoChBwaHBfY2xhc3Nf\
        cHJlZml4GCggASgJUg5waHBDbGFzc1ByZWZpeBIjCg1waHBfbmFtZXNwYWNlGCkgASgJUgxw\
        aHBOYW1lc3BhY2USNAoWcGhwX21ldGFkYXRhX25hbWVzcGFjZRgsIAEoCVIUcGhwTWV0YWRh\
        dGFOYW1lc3BhY2USIQoMcnVieV9wYWNrYWdlGC0gASgJUgtydWJ5UGFja2FnZRI3CghmZWF0\
        dXJlcxgyIAEoCzIbLmdvb2dsZS5wcm90b2J1Zi5GZWF0dXJlU2V0UghmZWF0dXJlcxJYChR1\
        bmludGVycHJldGVkX29wdGlvbhjnByADKAsyJC5nb29nbGUucHJvdG9idWYuVW5pbnRlcnBy\
        ZXRlZE9wdGlvblITdW5pbnRlcnByZXRlZE9wdGlvbiI6CgxPcHRpbWl6ZU1vZGUSCQoFU1BF\
        RUQQARINCglDT0RFX1NJWkUQAhIQCgxMSVRFX1JVTlRJTUUQAyoGCN4HEOcHKgkI6AcQgICA\
        gAIi3gMKDk1lc3NhZ2VPcHRpb25zEjwKF21lc3NhZ2Vfc2V0X3dpcmVfZm9ybWF0GAEgASgI\
        OgVmYWxzZVIUbWVzc2FnZVNldFdpcmVGb3JtYXQSTAofbm9fc3RhbmRhcmRfZGVzY3JpcHRv\
        cl9hY2Nlc3NvchgCIAEoCDoFZmFsc2VSHG5vU3RhbmRhcmREZXNjcmlwdG9yQWNjZXNzb3IS\
        JQoKZGVwcmVjYXRlZBgDIAEoCDoFZmFsc2VSCmRlcHJlY2F0ZWQSGwoJbWFwX2VudHJ5GAcg\
        ASgIUghtYXBFbnRyeRJWCiZkZXByZWNhdGVkX2xlZ2FjeV9qc29uX2ZpZWxkX2NvbmZsaWN0\
        cxgLIAEoCEICGAFSImRlcHJlY2F0ZWRMZWdhY3lKc29uRmllbGRDb25mbGljdHMSNwoIZmVh\
        dHVyZXMYDCABKAsyGy5nb29nbGUucHJvdG9idWYuRmVhdHVyZVNldFIIZmVhdHVyZXMSWAoU\
        dW5pbnRlcnByZXRlZF9vcHRpb24Y5wcgAygLMiQuZ29vZ2xlLnByb3RvYnVmLlVuaW50ZXJw\
        cmV0ZWRPcHRpb25SE3VuaW50ZXJwcmV0ZWRPcHRpb24qBgjeBxDnByoJCOgHEICAgIACIsIN\
        CgxGaWVsZE9wdGlvbnMSQQoFY3R5cGUYASABKA4yIy5nb29nbGUucHJvdG9idWYuRmllbGRP\
        cHRpb25zLkNUeXBlOgZTVFJJTkdSBWN0eXBlEhYKBnBhY2tlZBgCIAEoCFIGcGFja2VkEkcK\
        BmpzdHlwZRgGIAEoDjIkLmdvb2dsZS5wcm90b2J1Zi5GaWVsZE9wdGlvbnMuSlNUeXBlOglK\
        U19OT1JNQUxSBmpzdHlwZRIZCgRsYXp5GAUgASgIOgVmYWxzZVIEbGF6eRIuCg91bnZlcmlm\
        aWVkX2xhenkYDyABKAg6BWZhbHNlUg51bnZlcmlmaWVkTGF6eRIlCgpkZXByZWNhdGVkGAMg\
        ASgIOgVmYWxzZVIKZGVwcmVjYXRlZBIdCgR3ZWFrGAogASgIOgVmYWxzZUICGAFSBHdlYWsS\
        KAoMZGVidWdfcmVkYWN0GBAgASgIOgVmYWxzZVILZGVidWdSZWRhY3QSSwoJcmV0ZW50aW9u\
        GBEgASgOMi0uZ29vZ2xlLnByb3RvYnVmLkZpZWxkT3B0aW9ucy5PcHRpb25SZXRlbnRpb25S\
        CXJldGVudGlvbhJICgd0YXJnZXRzGBMgAygOMi4uZ29vZ2xlLnByb3RvYnVmLkZpZWxkT3B0\
        aW9ucy5PcHRpb25UYXJnZXRUeXBlUgd0YXJnZXRzElcKEGVkaXRpb25fZGVmYXVsdHMYFCAD\
        KAsyLC5nb29nbGUucHJvdG9idWYuRmllbGRPcHRpb25zLkVkaXRpb25EZWZhdWx0Ug9lZGl0\
        aW9uRGVmYXVsdHMSNwoIZmVhdHVyZXMYFSABKAsyGy5nb29nbGUucHJvdG9idWYuRmVhdHVy\
        ZVNldFIIZmVhdHVyZXMSVQoPZmVhdHVyZV9zdXBwb3J0GBYgASgLMiwuZ29vZ2xlLnByb3Rv\
        YnVmLkZpZWxkT3B0aW9ucy5GZWF0dXJlU3VwcG9ydFIOZmVhdHVyZVN1cHBvcnQSWAoUdW5p\
        bnRlcnByZXRlZF9vcHRpb24Y5wcgAygLMiQuZ29vZ2xlLnByb3RvYnVmLlVuaW50ZXJwcmV0\
        ZWRPcHRpb25SE3VuaW50ZXJwcmV0ZWRPcHRpb24aWgoORWRpdGlvbkRlZmF1bHQSMgoHZWRp\
        dGlvbhgDIAEoDjIYLmdvb2dsZS5wcm90b2J1Zi5FZGl0aW9uUgdlZGl0aW9uEhQKBXZhbHVl\
        GAIgASgJUgV2YWx1ZRq7AgoORmVhdHVyZVN1cHBvcnQSRwoSZWRpdGlvbl9pbnRyb2R1Y2Vk\
        GAEgASgOMhguZ29vZ2xlLnByb3RvYnVmLkVkaXRpb25SEWVkaXRpb25JbnRyb2R1Y2VkEkcK\
        EmVkaXRpb25fZGVwcmVjYXRlZBgCIAEoDjIYLmdvb2dsZS5wcm90b2J1Zi5FZGl0aW9uUhFl\
        ZGl0aW9uRGVwcmVjYXRlZBIvChNkZXByZWNhdGlvbl93YXJuaW5nGAMgASgJUhJkZXByZWNh\
        dGlvbldhcm5pbmcSQQoPZWRpdGlvbl9yZW1vdmVkGAQgASgOMhguZ29vZ2xlLnByb3RvYnVm\
        LkVkaXRpb25SDmVkaXRpb25SZW1vdmVkEiMKDXJlbW92YWxfZXJyb3IYBSABKAlSDHJlbW92\
        YWxFcnJvciIvCgVDVHlwZRIKCgZTVFJJTkcQABIICgRDT1JEEAESEAoMU1RSSU5HX1BJRUNF\
        EAIiNQoGSlNUeXBlEg0KCUpTX05PUk1BTBAAEg0KCUpTX1NUUklORxABEg0KCUpTX05VTUJF\
        UhACIlUKD09wdGlvblJldGVudGlvbhIVChFSRVRFTlRJT05fVU5LTk9XThAAEhUKEVJFVEVO\
        VElPTl9SVU5USU1FEAESFAoQUkVURU5USU9OX1NPVVJDRRACIowCChBPcHRpb25UYXJnZXRU\
        eXBlEhcKE1RBUkdFVF9UWVBFX1VOS05PV04QABIUChBUQVJHRVRfVFlQRV9GSUxFEAESHwob\
        VEFSR0VUX1RZUEVfRVhURU5TSU9OX1JBTkdFEAISFwoTVEFSR0VUX1RZUEVfTUVTU0FHRRAD\
        EhUKEVRBUkdFVF9UWVBFX0ZJRUxEEAQSFQoRVEFSR0VUX1RZUEVfT05FT0YQBRIUChBUQVJH\
        RVRfVFlQRV9FTlVNEAYSGgoWVEFSR0VUX1RZUEVfRU5VTV9FTlRSWRAHEhcKE1RBUkdFVF9U\
        WVBFX1NFUlZJQ0UQCBIWChJUQVJHRVRfVFlQRV9NRVRIT0QQCSoGCN4HEOcHKgkI6AcQgICA\
        gAIitAEKDE9uZW9mT3B0aW9ucxI3CghmZWF0dXJlcxgBIAEoCzIbLmdvb2dsZS5wcm90b2J1\
        Zi5GZWF0dXJlU2V0UghmZWF0dXJlcxJYChR1bmludGVycHJldGVkX29wdGlvbhjnByADKAsy\
        JC5nb29nbGUucHJvdG9idWYuVW5pbnRlcnByZXRlZE9wdGlvblITdW5pbnRlcnByZXRlZE9w\
        dGlvbioGCN4HEOcHKgkI6AcQgICAgAIi0wIKC0VudW1PcHRpb25zEh8KC2FsbG93X2FsaWFz\
        GAIgASgIUgphbGxvd0FsaWFzEiUKCmRlcHJlY2F0ZWQYAyABKAg6BWZhbHNlUgpkZXByZWNh\
        dGVkElYKJmRlcHJlY2F0ZWRfbGVnYWN5X2pzb25fZmllbGRfY29uZmxpY3RzGAYgASgIQgIY\
        AVIiZGVwcmVjYXRlZExlZ2FjeUpzb25GaWVsZENvbmZsaWN0cxI3CghmZWF0dXJlcxgHIAEo\
        CzIbLmdvb2dsZS5wcm90b2J1Zi5GZWF0dXJlU2V0UghmZWF0dXJlcxJYChR1bmludGVycHJl\
        dGVkX29wdGlvbhjnByADKAsyJC5nb29nbGUucHJvdG9idWYuVW5pbnRlcnByZXRlZE9wdGlv\
        blITdW5pbnRlcnByZXRlZE9wdGlvbioGCN4HEOcHKgkI6AcQgICAgAIi4AIKEEVudW1WYWx1\
        ZU9wdGlvbnMSJQoKZGVwcmVjYXRlZBgBIAEoCDoFZmFsc2VSCmRlcHJlY2F0ZWQSNwoIZmVh\
        dHVyZXMYAiABKAsyGy5nb29nbGUucHJvdG9idWYuRmVhdHVyZVNldFIIZmVhdHVyZXMSKAoM\
        ZGVidWdfcmVkYWN0GAMgASgIOgVmYWxzZVILZGVidWdSZWRhY3QSVQoPZmVhdHVyZV9zdXBw\
        b3J0GAQgASgLMiwuZ29vZ2xlLnByb3RvYnVmLkZpZWxkT3B0aW9ucy5GZWF0dXJlU3VwcG9y\
        dFIOZmVhdHVyZVN1cHBvcnQSWAoUdW5pbnRlcnByZXRlZF9vcHRpb24Y5wcgAygLMiQuZ29v\
        Z2xlLnByb3RvYnVmLlVuaW50ZXJwcmV0ZWRPcHRpb25SE3VuaW50ZXJwcmV0ZWRPcHRpb24q\
        BgjeBxDnByoJCOgHEICAgIACIt0BCg5TZXJ2aWNlT3B0aW9ucxI3CghmZWF0dXJlcxgiIAEo\
        CzIbLmdvb2dsZS5wcm90b2J1Zi5GZWF0dXJlU2V0UghmZWF0dXJlcxIlCgpkZXByZWNhdGVk\
        GCEgASgIOgVmYWxzZVIKZGVwcmVjYXRlZBJYChR1bmludGVycHJldGVkX29wdGlvbhjnByAD\
        KAsyJC5nb29nbGUucHJvdG9idWYuVW5pbnRlcnByZXRlZE9wdGlvblITdW5pbnRlcnByZXRl\
        ZE9wdGlvbioGCN4HEOcHKgkI6AcQgICAgAIioQMKDU1ldGhvZE9wdGlvbnMSJQoKZGVwcmVj\
        YXRlZBghIAEoCDoFZmFsc2VSCmRlcHJlY2F0ZWQScQoRaWRlbXBvdGVuY3lfbGV2ZWwYIiAB\
        KA4yLy5nb29nbGUucHJvdG9idWYuTWV0aG9kT3B0aW9ucy5JZGVtcG90ZW5jeUxldmVsOhNJ\
        REVNUE9URU5DWV9VTktOT1dOUhBpZGVtcG90ZW5jeUxldmVsEjcKCGZlYXR1cmVzGCMgASgL\
        MhsuZ29vZ2xlLnByb3RvYnVmLkZlYXR1cmVTZXRSCGZlYXR1cmVzElgKFHVuaW50ZXJwcmV0\
        ZWRfb3B0aW9uGOcHIAMoCzIkLmdvb2dsZS5wcm90b2J1Zi5VbmludGVycHJldGVkT3B0aW9u\
        UhN1bmludGVycHJldGVkT3B0aW9uIlAKEElkZW1wb3RlbmN5TGV2ZWwSFwoTSURFTVBPVEVO\
        Q1lfVU5LTk9XThAAEhMKD05PX1NJREVfRUZGRUNUUxABEg4KCklERU1QT1RFTlQQAioGCN4H\
        EOcHKgkI6AcQgICAgAIimgMKE1VuaW50ZXJwcmV0ZWRPcHRpb24SQQoEbmFtZRgCIAMoCzIt\
        Lmdvb2dsZS5wcm90b2J1Zi5VbmludGVycHJldGVkT3B0aW9uLk5hbWVQYXJ0UgRuYW1lEikK\
        EGlkZW50aWZpZXJfdmFsdWUYAyABKAlSD2lkZW50aWZpZXJWYWx1ZRIsChJwb3NpdGl2ZV9p\
        bnRfdmFsdWUYBCABKARSEHBvc2l0aXZlSW50VmFsdWUSLAoSbmVnYXRpdmVfaW50X3ZhbHVl\
        GAUgASgDUhBuZWdhdGl2ZUludFZhbHVlEiEKDGRvdWJsZV92YWx1ZRgGIAEoAVILZG91Ymxl\
        VmFsdWUSIQoMc3RyaW5nX3ZhbHVlGAcgASgMUgtzdHJpbmdWYWx1ZRInCg9hZ2dyZWdhdGVf\
        dmFsdWUYCCABKAlSDmFnZ3JlZ2F0ZVZhbHVlGkoKCE5hbWVQYXJ0EhsKCW5hbWVfcGFydBgB\
        IAIoCVIIbmFtZVBhcnQSIQoMaXNfZXh0ZW5zaW9uGAIgAigIUgtpc0V4dGVuc2lvbiKuEQoK\
        RmVhdHVyZVNldBKLAQoOZmllbGRfcHJlc2VuY2UYASABKA4yKS5nb29nbGUucHJvdG9idWYu\
        RmVhdHVyZVNldC5GaWVsZFByZXNlbmNlQjmIAQGYAQSYAQGiAQ0SCEVYUExJQ0lUGIQHogEN\
        EghJTVBMSUNJVBjnB6IBDRIIRVhQTElDSVQY6AdSDWZpZWxkUHJlc2VuY2USZgoJZW51bV90\
        eXBlGAIgASgOMiQuZ29vZ2xlLnByb3RvYnVmLkZlYXR1cmVTZXQuRW51bVR5cGVCI4gBAZgB\
        BpgBAaIBCxIGQ0xPU0VEGIQHogEJEgRPUEVOGOcHUghlbnVtVHlwZRKSAQoXcmVwZWF0ZWRf\
        ZmllbGRfZW5jb2RpbmcYAyABKA4yMS5nb29nbGUucHJvdG9idWYuRmVhdHVyZVNldC5SZXBl\
        YXRlZEZpZWxkRW5jb2RpbmdCJ4gBAZgBBJgBAaIBDRIIRVhQQU5ERUQYhAeiAQsSBlBBQ0tF\
        RBjnB1IVcmVwZWF0ZWRGaWVsZEVuY29kaW5nEngKD3V0ZjhfdmFsaWRhdGlvbhgEIAEoDjIq\
        Lmdvb2dsZS5wcm90b2J1Zi5GZWF0dXJlU2V0LlV0ZjhWYWxpZGF0aW9uQiOIAQGYAQSYAQGi\
        AQkSBE5PTkUYhAeiAQsSBlZFUklGWRjnB1IOdXRmOFZhbGlkYXRpb24SeAoQbWVzc2FnZV9l\
        bmNvZGluZxgFIAEoDjIrLmdvb2dsZS5wcm90b2J1Zi5GZWF0dXJlU2V0Lk1lc3NhZ2VFbmNv\
        ZGluZ0IgiAEBmAEEmAEBogEUEg9MRU5HVEhfUFJFRklYRUQYhAdSD21lc3NhZ2VFbmNvZGlu\
        ZxJ8Cgtqc29uX2Zvcm1hdBgGIAEoDjImLmdvb2dsZS5wcm90b2J1Zi5GZWF0dXJlU2V0Lkpz\
        b25Gb3JtYXRCM4gBAZgBA5gBBpgBAaIBFxISTEVHQUNZX0JFU1RfRUZGT1JUGIQHogEKEgVB\
        TExPVxjnB1IKanNvbkZvcm1hdBK2AQoUZW5mb3JjZV9uYW1pbmdfc3R5bGUYByABKA4yLi5n\
        b29nbGUucHJvdG9idWYuRmVhdHVyZVNldC5FbmZvcmNlTmFtaW5nU3R5bGVCVIgBApgBAZgB\
        ApgBA5gBBJgBBZgBBpgBB5gBCJgBCaIBERIMU1RZTEVfTEVHQUNZGIQHogEOEglTVFlMRTIw\
        MjQY6QeiAQ4SCVNUWUxFMjAyNhjqB1ISZW5mb3JjZU5hbWluZ1N0eWxlEsEBChlkZWZhdWx0\
        X3N5bWJvbF92aXNpYmlsaXR5GAggASgOMkUuZ29vZ2xlLnByb3RvYnVmLkZlYXR1cmVTZXQu\
        VmlzaWJpbGl0eUZlYXR1cmUuRGVmYXVsdFN5bWJvbFZpc2liaWxpdHlCPogBApgBAaIBDxIK\
        RVhQT1JUX0FMTBiEB6IBFRIQRVhQT1JUX1RPUF9MRVZFTBjpB6IBCxIGU1RSSUNUGOoHUhdk\
        ZWZhdWx0U3ltYm9sVmlzaWJpbGl0eRK9AQoUZW5mb3JjZV9wcm90b19saW1pdHMYCSABKA4y\
        QS5nb29nbGUucHJvdG9idWYuRmVhdHVyZVNldC5Qcm90b0xpbWl0c0ZlYXR1cmUuRW5mb3Jj\
        ZVByb3RvTGltaXRzQkiIAQKYAQaYAQOYAQSYAQWiAR4SGUxFR0FDWV9OT19FWFBMSUNJVF9M\
        SU1JVFMYhAeiARUSEFBST1RPX0xJTUlUUzIwMjYY6gdSEmVuZm9yY2VQcm90b0xpbWl0cxqX\
        AQoRVmlzaWJpbGl0eUZlYXR1cmUigQEKF0RlZmF1bHRTeW1ib2xWaXNpYmlsaXR5EiUKIURF\
        RkFVTFRfU1lNQk9MX1ZJU0lCSUxJVFlfVU5LTk9XThAAEg4KCkVYUE9SVF9BTEwQARIUChBF\
        WFBPUlRfVE9QX0xFVkVMEAISDQoJTE9DQUxfQUxMEAMSCgoGU1RSSUNUEAQaeQoSUHJvdG9M\
        aW1pdHNGZWF0dXJlImMKEkVuZm9yY2VQcm90b0xpbWl0cxIYChRQUk9UT19MSU1JVFNfVU5L\
        Tk9XThAAEh0KGUxFR0FDWV9OT19FWFBMSUNJVF9MSU1JVFMQARIUChBQUk9UT19MSU1JVFMy\
        MDI2EAIiXAoNRmllbGRQcmVzZW5jZRIaChZGSUVMRF9QUkVTRU5DRV9VTktOT1dOEAASDAoI\
        RVhQTElDSVQQARIMCghJTVBMSUNJVBACEhMKD0xFR0FDWV9SRVFVSVJFRBADIjcKCEVudW1U\
        eXBlEhUKEUVOVU1fVFlQRV9VTktOT1dOEAASCAoET1BFThABEgoKBkNMT1NFRBACIlYKFVJl\
        cGVhdGVkRmllbGRFbmNvZGluZxIjCh9SRVBFQVRFRF9GSUVMRF9FTkNPRElOR19VTktOT1dO\
        EAASCgoGUEFDS0VEEAESDAoIRVhQQU5ERUQQAiJDCg5VdGY4VmFsaWRhdGlvbhIbChdVVEY4\
        X1ZBTElEQVRJT05fVU5LTk9XThAAEgoKBlZFUklGWRACEggKBE5PTkUQAyJTCg9NZXNzYWdl\
        RW5jb2RpbmcSHAoYTUVTU0FHRV9FTkNPRElOR19VTktOT1dOEAASEwoPTEVOR1RIX1BSRUZJ\
        WEVEEAESDQoJREVMSU1JVEVEEAIiSAoKSnNvbkZvcm1hdBIXChNKU09OX0ZPUk1BVF9VTktO\
        T1dOEAASCQoFQUxMT1cQARIWChJMRUdBQ1lfQkVTVF9FRkZPUlQQAiJmChJFbmZvcmNlTmFt\
        aW5nU3R5bGUSIAocRU5GT1JDRV9OQU1JTkdfU1RZTEVfVU5LTk9XThAAEg0KCVNUWUxFMjAy\
        NBABEhAKDFNUWUxFX0xFR0FDWRACEg0KCVNUWUxFMjAyNhADKgYI6AcQi04qBgiLThCQTioG\
        CJBOEJFOItkDChJGZWF0dXJlU2V0RGVmYXVsdHMSWAoIZGVmYXVsdHMYASADKAsyPC5nb29n\
        bGUucHJvdG9idWYuRmVhdHVyZVNldERlZmF1bHRzLkZlYXR1cmVTZXRFZGl0aW9uRGVmYXVs\
        dFIIZGVmYXVsdHMSQQoPbWluaW11bV9lZGl0aW9uGAQgASgOMhguZ29vZ2xlLnByb3RvYnVm\
        LkVkaXRpb25SDm1pbmltdW1FZGl0aW9uEkEKD21heGltdW1fZWRpdGlvbhgFIAEoDjIYLmdv\
        b2dsZS5wcm90b2J1Zi5FZGl0aW9uUg5tYXhpbXVtRWRpdGlvbhriAQoYRmVhdHVyZVNldEVk\
        aXRpb25EZWZhdWx0EjIKB2VkaXRpb24YAyABKA4yGC5nb29nbGUucHJvdG9idWYuRWRpdGlv\
        blIHZWRpdGlvbhJOChRvdmVycmlkYWJsZV9mZWF0dXJlcxgEIAEoCzIbLmdvb2dsZS5wcm90\
        b2J1Zi5GZWF0dXJlU2V0UhNvdmVycmlkYWJsZUZlYXR1cmVzEkIKDmZpeGVkX2ZlYXR1cmVz\
        GAUgASgLMhsuZ29vZ2xlLnByb3RvYnVmLkZlYXR1cmVTZXRSDWZpeGVkRmVhdHVyZXMitQIK\
        DlNvdXJjZUNvZGVJbmZvEkQKCGxvY2F0aW9uGAEgAygLMiguZ29vZ2xlLnByb3RvYnVmLlNv\
        dXJjZUNvZGVJbmZvLkxvY2F0aW9uUghsb2NhdGlvbhrOAQoITG9jYXRpb24SFgoEcGF0aBgB\
        IAMoBUICEAFSBHBhdGgSFgoEc3BhbhgCIAMoBUICEAFSBHNwYW4SKQoQbGVhZGluZ19jb21t\
        ZW50cxgDIAEoCVIPbGVhZGluZ0NvbW1lbnRzEisKEXRyYWlsaW5nX2NvbW1lbnRzGAQgASgJ\
        UhB0cmFpbGluZ0NvbW1lbnRzEjoKGWxlYWRpbmdfZGV0YWNoZWRfY29tbWVudHMYBiADKAlS\
        F2xlYWRpbmdEZXRhY2hlZENvbW1lbnRzKgwIgOzK/wEQgezK/wEi0AIKEUdlbmVyYXRlZENv\
        ZGVJbmZvEk0KCmFubm90YXRpb24YASADKAsyLS5nb29nbGUucHJvdG9idWYuR2VuZXJhdGVk\
        Q29kZUluZm8uQW5ub3RhdGlvblIKYW5ub3RhdGlvbhrrAQoKQW5ub3RhdGlvbhIWCgRwYXRo\
        GAEgAygFQgIQAVIEcGF0aBIfCgtzb3VyY2VfZmlsZRgCIAEoCVIKc291cmNlRmlsZRIUCgVi\
        ZWdpbhgDIAEoBVIFYmVnaW4SEAoDZW5kGAQgASgFUgNlbmQSUgoIc2VtYW50aWMYBSABKA4y\
        Ni5nb29nbGUucHJvdG9idWYuR2VuZXJhdGVkQ29kZUluZm8uQW5ub3RhdGlvbi5TZW1hbnRp\
        Y1IIc2VtYW50aWMiKAoIU2VtYW50aWMSCAoETk9ORRAAEgcKA1NFVBABEgkKBUFMSUFTEAIq\
        0QIKB0VkaXRpb24SEwoPRURJVElPTl9VTktOT1dOEAASEwoORURJVElPTl9MRUdBQ1kQhAcS\
        EwoORURJVElPTl9QUk9UTzIQ5gcSEwoORURJVElPTl9QUk9UTzMQ5wcSEQoMRURJVElPTl8y\
        MDIzEOgHEhEKDEVESVRJT05fMjAyNBDpBxIRCgxFRElUSU9OXzIwMjYQ6gcSFQoQRURJVElP\
        Tl9VTlNUQUJMRRCPThIXChNFRElUSU9OXzFfVEVTVF9PTkxZEAESFwoTRURJVElPTl8yX1RF\
        U1RfT05MWRACEh0KF0VESVRJT05fOTk5OTdfVEVTVF9PTkxZEJ2NBhIdChdFRElUSU9OXzk5\
        OTk4X1RFU1RfT05MWRCejQYSHQoXRURJVElPTl85OTk5OV9URVNUX09OTFkQn40GEhMKC0VE\
        SVRJT05fTUFYEP////8HKlUKEFN5bWJvbFZpc2liaWxpdHkSFAoQVklTSUJJTElUWV9VTlNF\
        VBAAEhQKEFZJU0lCSUxJVFlfTE9DQUwQARIVChFWSVNJQklMSVRZX0VYUE9SVBAC"),
    ("google/protobuf/duration.proto",
        "Ch5nb29nbGUvcHJvdG9idWYvZHVyYXRpb24ucHJvdG8SD2dvb2dsZS5wcm90b2J1ZiI6CghE\
        dXJhdGlvbhIYCgdzZWNvbmRzGAEgASgDUgdzZWNvbmRzEhQKBW5hbm9zGAIgASgFUgVuYW5v\
        c0KDAQoTY29tLmdvb2dsZS5wcm90b2J1ZkINRHVyYXRpb25Qcm90b1ABWjFnb29nbGUuZ29s\
        YW5nLm9yZy9wcm90b2J1Zi90eXBlcy9rbm93bi9kdXJhdGlvbnBi+AEBogIDR1BCqgIeR29v\
        Z2xlLlByb3RvYnVmLldlbGxLbm93blR5cGVzYgZwcm90bzM="),
    ("google/protobuf/empty.proto",
        "Chtnb29nbGUvcHJvdG9idWYvZW1wdHkucHJvdG8SD2dvb2dsZS5wcm90b2J1ZiIHCgVFbXB0\
        eUJ9ChNjb20uZ29vZ2xlLnByb3RvYnVmQgpFbXB0eVByb3RvUAFaLmdvb2dsZS5nb2xhbmcu\
        b3JnL3Byb3RvYnVmL3R5cGVzL2tub3duL2VtcHR5cGL4AQGiAgNHUEKqAh5Hb29nbGUuUHJv\
        dG9idWYuV2VsbEtub3duVHlwZXNiBnByb3RvMw=="),
    ("google/protobuf/field_mask.proto",
        "CiBnb29nbGUvcHJvdG9idWYvZmllbGRfbWFzay5wcm90bxIPZ29vZ2xlLnByb3RvYnVmIiEK\
        CUZpZWxkTWFzaxIUCgVwYXRocxgBIAMoCVIFcGF0aHNChQEKE2NvbS5nb29nbGUucHJvdG9i\
        dWZCDkZpZWxkTWFza1Byb3RvUAFaMmdvb2dsZS5nb2xhbmcub3JnL3Byb3RvYnVmL3R5cGVz\
        L2tub3duL2ZpZWxkbWFza3Bi+AEBogIDR1BCqgIeR29vZ2xlLlByb3RvYnVmLldlbGxLbm93\
        blR5cGVzYgZwcm90bzM="),
    ("google/protobuf/go_features.proto",
        "CiFnb29nbGUvcHJvdG9idWYvZ29fZmVhdHVyZXMucHJvdG8SAnBiGiBnb29nbGUvcHJvdG9i\
        dWYvZGVzY3JpcHRvci5wcm90byKUBwoKR29GZWF0dXJlcxK+AQoabGVnYWN5X3VubWFyc2hh\
        bF9qc29uX2VudW0YASABKAhCgAGIAQGYAQaYAQGiAQkSBHRydWUYhAeiAQoSBWZhbHNlGOcH\
        sgFbCOgHEOgHGlNUaGUgbGVnYWN5IFVubWFyc2hhbEpTT04gQVBJIGlzIGRlcHJlY2F0ZWQg\
        YW5kIHdpbGwgYmUgcmVtb3ZlZCBpbiBhIGZ1dHVyZSBlZGl0aW9uLlIXbGVnYWN5VW5tYXJz\
        aGFsSnNvbkVudW0SdAoJYXBpX2xldmVsGAIgASgOMhcucGIuR29GZWF0dXJlcy5BUElMZXZl\
        bEI+iAEBmAEDmAEBogEaEhVBUElfTEVWRUxfVU5TUEVDSUZJRUQYhAeiAQ8SCkFQSV9PUEFR\
        VUUY6QeyAQMI6AdSCGFwaUxldmVsEnwKEXN0cmlwX2VudW1fcHJlZml4GAMgASgOMh4ucGIu\
        R29GZWF0dXJlcy5TdHJpcEVudW1QcmVmaXhCMIgBAZgBBpgBB5gBAaIBGxIWU1RSSVBfRU5V\
        TV9QUkVGSVhfS0VFUBiEB7IBAwjpB1IPc3RyaXBFbnVtUHJlZml4EoYBCg1vcHRpbWl6ZV9t\
        b2RlGAQgASgOMi8ucGIuR29GZWF0dXJlcy5PcHRpbWl6ZU1vZGVGZWF0dXJlLk9wdGltaXpl\
        TW9kZUIwiAEBmAEDmAEBogEeEhlPUFRJTUlaRV9NT0RFX1VOU1BFQ0lGSUVEGIQHsgEDCOkH\
        UgxvcHRpbWl6ZU1vZGUaXgoTT3B0aW1pemVNb2RlRmVhdHVyZSJHCgxPcHRpbWl6ZU1vZGUS\
        HQoZT1BUSU1JWkVfTU9ERV9VTlNQRUNJRklFRBAAEgkKBVNQRUVEEAESDQoJQ09ERV9TSVpF\
        EAIiUwoIQVBJTGV2ZWwSGQoVQVBJX0xFVkVMX1VOU1BFQ0lGSUVEEAASDAoIQVBJX09QRU4Q\
        ARIOCgpBUElfSFlCUklEEAISDgoKQVBJX09QQVFVRRADIpIBCg9TdHJpcEVudW1QcmVmaXgS\
        IQodU1RSSVBfRU5VTV9QUkVGSVhfVU5TUEVDSUZJRUQQABIaChZTVFJJUF9FTlVNX1BSRUZJ\
        WF9LRUVQEAESIwofU1RSSVBfRU5VTV9QUkVGSVhfR0VORVJBVEVfQk9USBACEhsKF1NUUklQ\
        X0VOVU1fUFJFRklYX1NUUklQEAM6PAoCZ28SGy5nb29nbGUucHJvdG9idWYuRmVhdHVyZVNl\
        dBjqByABKAsyDi5wYi5Hb0ZlYXR1cmVzUgJnb0IvWi1nb29nbGUuZ29sYW5nLm9yZy9wcm90\
        b2J1Zi90eXBlcy9nb2ZlYXR1cmVzcGI="),
    ("google/protobuf/java_features.proto",
        "CiNnb29nbGUvcHJvdG9idWYvamF2YV9mZWF0dXJlcy5wcm90bxICcGIaIGdvb2dsZS9wcm90\
        b2J1Zi9kZXNjcmlwdG9yLnByb3RvIt8ICgxKYXZhRmVhdHVyZXMSkAIKEmxlZ2FjeV9jbG9z\
        ZWRfZW51bRgBIAEoCELhAYgBAZgBBJgBAaIBCRIEdHJ1ZRiEB6IBChIFZmFsc2UY5weyAbsB\
        COgHEOgHGrIBVGhlIGxlZ2FjeSBjbG9zZWQgZW51bSBiZWhhdmlvciBpbiBKYXZhIGlzIGRl\
        cHJlY2F0ZWQgYW5kIGlzIHNjaGVkdWxlZCB0byBiZSByZW1vdmVkIGluIGVkaXRpb24gMjAy\
        NS4gIFNlZSBodHRwOi8vcHJvdG9idWYuZGV2L3Byb2dyYW1taW5nLWd1aWRlcy9lbnVtLyNq\
        YXZhIGZvciBtb3JlIGluZm9ybWF0aW9uLlIQbGVnYWN5Q2xvc2VkRW51bRKvAgoPdXRmOF92\
        YWxpZGF0aW9uGAIgASgOMh8ucGIuSmF2YUZlYXR1cmVzLlV0ZjhWYWxpZGF0aW9uQuQBiAEB\
        mAEEmAEBogEMEgdERUZBVUxUGIQHsgHIAQjoBxDpBxq/AVRoZSBKYXZhLXNwZWNpZmljIHV0\
        ZjggdmFsaWRhdGlvbiBmZWF0dXJlIGlzIGRlcHJlY2F0ZWQgYW5kIGlzIHNjaGVkdWxlZCB0\
        byBiZSByZW1vdmVkIGluIGVkaXRpb24gMjAyNS4gIFV0ZjggdmFsaWRhdGlvbiBiZWhhdmlv\
        ciBzaG91bGQgdXNlIHRoZSBnbG9iYWwgY3Jvc3MtbGFuZ3VhZ2UgdXRmOF92YWxpZGF0aW9u\
        IGZlYXR1cmUuUg51dGY4VmFsaWRhdGlvbhI7CgpsYXJnZV9lbnVtGAMgASgIQhyIAQGYAQaY\
        AQGiAQoSBWZhbHNlGIQHsgEDCOkHUglsYXJnZUVudW0SbgofdXNlX29sZF9vdXRlcl9jbGFz\
        c25hbWVfZGVmYXVsdBgEIAEoCEIoiAEBmAEBogEJEgR0cnVlGIQHogEKEgVmYWxzZRjpB7IB\
        BgjpByDpB1IbdXNlT2xkT3V0ZXJDbGFzc25hbWVEZWZhdWx0EpABChJuZXN0X2luX2ZpbGVf\
        Y2xhc3MYBSABKA4yNy5wYi5KYXZhRmVhdHVyZXMuTmVzdEluRmlsZUNsYXNzRmVhdHVyZS5O\
        ZXN0SW5GaWxlQ2xhc3NCKogBAZgBA5gBBpgBCKIBCxIGTEVHQUNZGIQHogEHEgJOTxjpB7IB\
        AwjpB1IPbmVzdEluRmlsZUNsYXNzGnwKFk5lc3RJbkZpbGVDbGFzc0ZlYXR1cmUiWAoPTmVz\
        dEluRmlsZUNsYXNzEh4KGk5FU1RfSU5fRklMRV9DTEFTU19VTktOT1dOEAASBgoCTk8QARIH\
        CgNZRVMQAhIUCgZMRUdBQ1kQAxoIIgYI6Qcg6QdKCAgBEICAgIACIkYKDlV0ZjhWYWxpZGF0\
        aW9uEhsKF1VURjhfVkFMSURBVElPTl9VTktOT1dOEAASCwoHREVGQVVMVBABEgoKBlZFUklG\
        WRACSgQIBhAHOkIKBGphdmESGy5nb29nbGUucHJvdG9idWYuRmVhdHVyZVNldBjpByABKAsy\
        EC5wYi5KYXZhRmVhdHVyZXNSBGphdmFCKAoTY29tLmdvb2dsZS5wcm90b2J1ZkIRSmF2YUZl\
        YXR1cmVzUHJvdG8="),
    ("google/protobuf/source_context.proto",
        "CiRnb29nbGUvcHJvdG9idWYvc291cmNlX2NvbnRleHQucHJvdG8SD2dvb2dsZS5wcm90b2J1\
        ZiIsCg1Tb3VyY2VDb250ZXh0EhsKCWZpbGVfbmFtZRgBIAEoCVIIZmlsZU5hbWVCigEKE2Nv\
        bS5nb29nbGUucHJvdG9idWZCElNvdXJjZUNvbnRleHRQcm90b1ABWjZnb29nbGUuZ29sYW5n\
        Lm9yZy9wcm90b2J1Zi90eXBlcy9rbm93bi9zb3VyY2Vjb250ZXh0cGKiAgNHUEKqAh5Hb29n\
        bGUuUHJvdG9idWYuV2VsbEtub3duVHlwZXNiBnByb3RvMw=="),
    ("google/protobuf/struct.proto",
        "Chxnb29nbGUvcHJvdG9idWYvc3RydWN0LnByb3RvEg9nb29nbGUucHJvdG9idWYimAEKBlN0\
        cnVjdBI7CgZmaWVsZHMYASADKAsyIy5nb29nbGUucHJvdG9idWYuU3RydWN0LkZpZWxkc0Vu\
        dHJ5UgZmaWVsZHMaUQoLRmllbGRzRW50cnkSEAoDa2V5GAEgASgJUgNrZXkSLAoFdmFsdWUY\
        AiABKAsyFi5nb29nbGUucHJvdG9idWYuVmFsdWVSBXZhbHVlOgI4ASKyAgoFVmFsdWUSOwoK\
        bnVsbF92YWx1ZRgBIAEoDjIaLmdvb2dsZS5wcm90b2J1Zi5OdWxsVmFsdWVIAFIJbnVsbFZh\
        bHVlEiMKDG51bWJlcl92YWx1ZRgCIAEoAUgAUgtudW1iZXJWYWx1ZRIjCgxzdHJpbmdfdmFs\
        dWUYAyABKAlIAFILc3RyaW5nVmFsdWUSHwoKYm9vbF92YWx1ZRgEIAEoCEgAUglib29sVmFs\
        dWUSPAoMc3RydWN0X3ZhbHVlGAUgASgLMhcuZ29vZ2xlLnByb3RvYnVmLlN0cnVjdEgAUgtz\
        dHJ1Y3RWYWx1ZRI7CgpsaXN0X3ZhbHVlGAYgASgLMhouZ29vZ2xlLnByb3RvYnVmLkxpc3RW\
        YWx1ZUgAUglsaXN0VmFsdWVCBgoEa2luZCI7CglMaXN0VmFsdWUSLgoGdmFsdWVzGAEgAygL\
        MhYuZ29vZ2xlLnByb3RvYnVmLlZhbHVlUgZ2YWx1ZXMqGwoJTnVsbFZhbHVlEg4KCk5VTExf\
        VkFMVUUQAEJ/ChNjb20uZ29vZ2xlLnByb3RvYnVmQgtTdHJ1Y3RQcm90b1ABWi9nb29nbGUu\
        Z29sYW5nLm9yZy9wcm90b2J1Zi90eXBlcy9rbm93bi9zdHJ1Y3RwYvgBAaICA0dQQqoCHkdv\
        b2dsZS5Qcm90b2J1Zi5XZWxsS25vd25UeXBlc2IGcHJvdG8z"),
    ("google/protobuf/timestamp.proto",
        "Ch9nb29nbGUvcHJvdG9idWYvdGltZXN0YW1wLnByb3RvEg9nb29nbGUucHJvdG9idWYiOwoJ\
        VGltZXN0YW1wEhgKB3NlY29uZHMYASABKANSB3NlY29uZHMSFAoFbmFub3MYAiABKAVSBW5h\
        bm9zQoUBChNjb20uZ29vZ2xlLnByb3RvYnVmQg5UaW1lc3RhbXBQcm90b1ABWjJnb29nbGUu\
        Z29sYW5nLm9yZy9wcm90b2J1Zi90eXBlcy9rbm93bi90aW1lc3RhbXBwYvgBAaICA0dQQqoC\
        Hkdvb2dsZS5Qcm90b2J1Zi5XZWxsS25vd25UeXBlc2IGcHJvdG8z"),
    ("google/protobuf/type.proto",
        "Chpnb29nbGUvcHJvdG9idWYvdHlwZS5wcm90bxIPZ29vZ2xlLnByb3RvYnVmGhlnb29nbGUv\
        cHJvdG9idWYvYW55LnByb3RvGiRnb29nbGUvcHJvdG9idWYvc291cmNlX2NvbnRleHQucHJv\
        dG8ipwIKBFR5cGUSEgoEbmFtZRgBIAEoCVIEbmFtZRIuCgZmaWVsZHMYAiADKAsyFi5nb29n\
        bGUucHJvdG9idWYuRmllbGRSBmZpZWxkcxIWCgZvbmVvZnMYAyADKAlSBm9uZW9mcxIxCgdv\
        cHRpb25zGAQgAygLMhcuZ29vZ2xlLnByb3RvYnVmLk9wdGlvblIHb3B0aW9ucxJFCg5zb3Vy\
        Y2VfY29udGV4dBgFIAEoCzIeLmdvb2dsZS5wcm90b2J1Zi5Tb3VyY2VDb250ZXh0Ug1zb3Vy\
        Y2VDb250ZXh0Ei8KBnN5bnRheBgGIAEoDjIXLmdvb2dsZS5wcm90b2J1Zi5TeW50YXhSBnN5\
        bnRheBIYCgdlZGl0aW9uGAcgASgJUgdlZGl0aW9uIrQGCgVGaWVsZBIvCgRraW5kGAEgASgO\
        MhsuZ29vZ2xlLnByb3RvYnVmLkZpZWxkLktpbmRSBGtpbmQSRAoLY2FyZGluYWxpdHkYAiAB\
        KA4yIi5nb29nbGUucHJvdG9idWYuRmllbGQuQ2FyZGluYWxpdHlSC2NhcmRpbmFsaXR5EhYK\
        Bm51bWJlchgDIAEoBVIGbnVtYmVyEhIKBG5hbWUYBCABKAlSBG5hbWUSGQoIdHlwZV91cmwY\
        BiABKAlSB3R5cGVVcmwSHwoLb25lb2ZfaW5kZXgYByABKAVSCm9uZW9mSW5kZXgSFgoGcGFj\
        a2VkGAggASgIUgZwYWNrZWQSMQoHb3B0aW9ucxgJIAMoCzIXLmdvb2dsZS5wcm90b2J1Zi5P\
        cHRpb25SB29wdGlvbnMSGwoJanNvbl9uYW1lGAogASgJUghqc29uTmFtZRIjCg1kZWZhdWx0\
        X3ZhbHVlGAsgASgJUgxkZWZhdWx0VmFsdWUiyAIKBEtpbmQSEAoMVFlQRV9VTktOT1dOEAAS\
        DwoLVFlQRV9ET1VCTEUQARIOCgpUWVBFX0ZMT0FUEAISDgoKVFlQRV9JTlQ2NBADEg8KC1RZ\
        UEVfVUlOVDY0EAQSDgoKVFlQRV9JTlQzMhAFEhAKDFRZUEVfRklYRUQ2NBAGEhAKDFRZUEVf\
        RklYRUQzMhAHEg0KCVRZUEVfQk9PTBAIEg8KC1RZUEVfU1RSSU5HEAkSDgoKVFlQRV9HUk9V\
        UBAKEhAKDFRZUEVfTUVTU0FHRRALEg4KClRZUEVfQllURVMQDBIPCgtUWVBFX1VJTlQzMhAN\
        Eg0KCVRZUEVfRU5VTRAOEhEKDVRZUEVfU0ZJWEVEMzIQDxIRCg1UWVBFX1NGSVhFRDY0EBAS\
        DwoLVFlQRV9TSU5UMzIQERIPCgtUWVBFX1NJTlQ2NBASInQKC0NhcmRpbmFsaXR5EhcKE0NB\
        UkRJTkFMSVRZX1VOS05PV04QABIYChRDQVJESU5BTElUWV9PUFRJT05BTBABEhgKFENBUkRJ\
        TkFMSVRZX1JFUVVJUkVEEAISGAoUQ0FSRElOQUxJVFlfUkVQRUFURUQQAyKZAgoERW51bRIS\
        CgRuYW1lGAEgASgJUgRuYW1lEjgKCWVudW12YWx1ZRgCIAMoCzIaLmdvb2dsZS5wcm90b2J1\
        Zi5FbnVtVmFsdWVSCWVudW12YWx1ZRIxCgdvcHRpb25zGAMgAygLMhcuZ29vZ2xlLnByb3Rv\
        YnVmLk9wdGlvblIHb3B0aW9ucxJFCg5zb3VyY2VfY29udGV4dBgEIAEoCzIeLmdvb2dsZS5w\
        cm90b2J1Zi5Tb3VyY2VDb250ZXh0Ug1zb3VyY2VDb250ZXh0Ei8KBnN5bnRheBgFIAEoDjIX\
        Lmdvb2dsZS5wcm90b2J1Zi5TeW50YXhSBnN5bnRheBIYCgdlZGl0aW9uGAYgASgJUgdlZGl0\
        aW9uImoKCUVudW1WYWx1ZRISCgRuYW1lGAEgASgJUgRuYW1lEhYKBm51bWJlchgCIAEoBVIG\
        bnVtYmVyEjEKB29wdGlvbnMYAyADKAsyFy5nb29nbGUucHJvdG9idWYuT3B0aW9uUgdvcHRp\
        b25zIkgKBk9wdGlvbhISCgRuYW1lGAEgASgJUgRuYW1lEioKBXZhbHVlGAIgASgLMhQuZ29v\
        Z2xlLnByb3RvYnVmLkFueVIFdmFsdWUqQwoGU3ludGF4EhEKDVNZTlRBWF9QUk9UTzIQABIR\
        Cg1TWU5UQVhfUFJPVE8zEAESEwoPU1lOVEFYX0VESVRJT05TEAJCewoTY29tLmdvb2dsZS5w\
        cm90b2J1ZkIJVHlwZVByb3RvUAFaLWdvb2dsZS5nb2xhbmcub3JnL3Byb3RvYnVmL3R5cGVz\
        L2tub3duL3R5cGVwYvgBAaICA0dQQqoCHkdvb2dsZS5Qcm90b2J1Zi5XZWxsS25vd25UeXBl\
        c2IGcHJvdG8z"),
    ("google/protobuf/wrappers.proto",
        "Ch5nb29nbGUvcHJvdG9idWYvd3JhcHBlcnMucHJvdG8SD2dvb2dsZS5wcm90b2J1ZiIjCgtE\
        b3VibGVWYWx1ZRIUCgV2YWx1ZRgBIAEoAVIFdmFsdWUiIgoKRmxvYXRWYWx1ZRIUCgV2YWx1\
        ZRgBIAEoAlIFdmFsdWUiIgoKSW50NjRWYWx1ZRIUCgV2YWx1ZRgBIAEoA1IFdmFsdWUiIwoL\
        VUludDY0VmFsdWUSFAoFdmFsdWUYASABKARSBXZhbHVlIiIKCkludDMyVmFsdWUSFAoFdmFs\
        dWUYASABKAVSBXZhbHVlIiMKC1VJbnQzMlZhbHVlEhQKBXZhbHVlGAEgASgNUgV2YWx1ZSIh\
        CglCb29sVmFsdWUSFAoFdmFsdWUYASABKAhSBXZhbHVlIiMKC1N0cmluZ1ZhbHVlEhQKBXZh\
        bHVlGAEgASgJUgV2YWx1ZSIiCgpCeXRlc1ZhbHVlEhQKBXZhbHVlGAEgASgMUgV2YWx1ZUKD\
        AQoTY29tLmdvb2dsZS5wcm90b2J1ZkINV3JhcHBlcnNQcm90b1ABWjFnb29nbGUuZ29sYW5n\
        Lm9yZy9wcm90b2J1Zi90eXBlcy9rbm93bi93cmFwcGVyc3Bi+AEBogIDR1BCqgIeR29vZ2xl\
        LlByb3RvYnVmLldlbGxLbm93blR5cGVzYgZwcm90bzM="),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_descriptors_recovers_file_descriptor_from_synthesized_reflection_cctor() {
        let dir = crate::root_hygiene::test_fixture_root("c81-protobuf-desc");
        let dll_path = dir.join("DemoProto.dll");
        // Base64 of FileDescriptorProto { name: "demo.proto", package: "demo.v1", message_type: [{ name: "Ping" }] }
        // 0a 0a "demo.proto"  12 07 "demo.v1"  22 06 (0a 04 "Ping")
        let b64 = "CgpkZW1vLnByb3RvEgdkZW1vLnYxIgYKBFBpbmc=";
        let pe = super::super::cil_scan::build_test_managed_pe(
            b64,
            "12345678-9abc-def0-1234-56789abcdef0",
        );
        std::fs::write(&dll_path, pe).expect("write synthetic protobuf assembly");

        let out = super::super::call(
            "recover_protobuf_descriptors",
            &obj(vec![("path", s(dll_path.to_str().unwrap()))]),
        )
        .expect("recover_protobuf_descriptors");

        let descriptors = out.get("descriptors").unwrap().array().unwrap();
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].get("file").unwrap().text().unwrap(), "demo.proto");
        assert_eq!(descriptors[0].get("package").unwrap().text().unwrap(), "demo.v1");
        let msgs = descriptors[0].get("message_types").unwrap().array().unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text().unwrap(), "Ping");
        assert!(out.get("descriptor_set").is_ok());
    }
}
