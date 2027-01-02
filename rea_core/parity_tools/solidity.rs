//! verify_solidity_metadata — ports upstream
//! src/evm/SolidityMetadata.ts (terminal CBOR trailer detection, the
//! bounded metadata tokenizer and the scalar projection),
//! src/evm/EvmBytecodeCarrier.ts (raw and hex carrier decoding),
//! src/evm/IpfsFileHash.ts (the IPFS UnixFS file multihash),
//! src/domain/evm/solidityMetadataBinding.ts (the commitment binding and
//! the result schema) and src/evm/SolidityMetadataBindingProvider.ts
//! (the orchestration and the limitation statements).
//!
//! The tool checks whether a caller-selected metadata JSON file is the one
//! committed to by the CBOR trailer of local EVM bytecode (raw or hex). It
//! compares the exact file bytes with an IPFS commitment: match, mismatch
//! or unverified with a reason. Offline: no engine, execution, IPFS/Swarm
//! or source retrieval.
//!
//! Documented deviations from upstream, all internal:
//! - the CBOR tokenizer stack is mirrored by a fused recursive decoder with
//!   the same remaining-count, depth and map-key bookkeeping;
//! - key identity length is counted in Unicode scalar values where
//!   upstream counts UTF-16 code units; the two agree for every key the
//!   profile admits without astral characters;
//! - SHA-256 reaches this module through the tree's plist::sha256, so the
//!   multihash payload is rebuilt from its hex form.

use super::{flag, n_u64, obj, s, strings, Out};
use crate::Json;
use crate::plist;
use std::collections::BTreeSet;

/// The metadata profile every result carries.
const PROFILE: &str = "terminal-cbor-scalars-v1";
/// MAX_DEPTH: the nesting bound of the bounded metadata tokenizer.
const MAX_DEPTH: usize = 64;
/// CHUNK_BYTES and MAX_LINKS: the IPFS UnixFS chunking bounds.
const CHUNK_BYTES: usize = 262_144;
const MAX_LINKS: usize = 174;
const IPFS_MAX_FILE_BYTES: usize = CHUNK_BYTES * MAX_LINKS;
/// The two parameter budgets and their defaults.
const DEFAULT_MAX_FILE_BYTES: i64 = 4 * 1024 * 1024;
const DEFAULT_MAX_METADATA_BYTES: i64 = 16 * 1024 * 1024;

/// The commitment schemes the binding recognises.
const SCHEMES: [&str; 3] = ["ipfs", "bzzr0", "bzzr1"];

/// The three limitation statements every result carries, in upstream order.
const LIMITATIONS: [&str; 3] = [
    "A match shows only that these exact metadata bytes have the hash recorded at the end of the selected bytecode. It does not verify source code, compilation, deployment or who produced either file.",
    "Only IPFS commitments are compared; Swarm (bzzr0, bzzr1) commitments stay unverified. A reformatted or newline-terminated copy of the metadata is a different file and does not match.",
    "Source URLs and hashes inside the metadata are not read or retrieved.",
];

const UNAVAILABLE_DIAGNOSTIC: &str = "No plausible terminal CBOR map was identified; Solidity origin and metadata absence remain unknown.";
const PARTIAL_DIAGNOSTIC: &str = "Nested containers are uninterpreted; their exact bytes remain at the recorded range in original bytecode.";

// ---------------------------------------------------------------------------
// The decoded CBOR value and the decoder's failure shape.
// ---------------------------------------------------------------------------

enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Null,
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
}

/// A decode refusal: the diagnostic text plus the optional admission record
/// upstream attaches to EvmAdmissionError causes.
struct Failure {
    diagnostic: String,
    admission: Option<Json>,
}

impl Failure {
    fn code(code: &str) -> Self {
        Failure {
            diagnostic: code.to_string(),
            admission: None,
        }
    }

    fn message(text: &str) -> Self {
        Failure {
            diagnostic: text.to_string(),
            admission: None,
        }
    }

    fn admission(code: &str, detail: Option<Json>) -> Self {
        let admission = match detail {
            Some(detail) => obj(vec![("code", s(code)), ("detail", detail)]),
            None => obj(vec![("code", s(code))]),
        };
        Failure {
            diagnostic: code.to_string(),
            admission: Some(admission),
        }
    }
}

fn truncated() -> Failure {
    Failure::message("CBOR value is truncated.")
}

// ---------------------------------------------------------------------------
// The bounded metadata tokenizer (BoundedMetadataTokenizer).
//
// remaining[] tracks the children left in every open collection and
// map_keys[] the scalar keys seen at each map's key positions, exactly as
// the upstream tokenizer does; a container read at a key position flags
// hasContainerKey instead of colliding, and the whole tree is rechecked
// afterwards by validateMapKeys.
// ---------------------------------------------------------------------------

struct MetadataDecoder<'a> {
    bytes: &'a [u8],
    at: usize,
    remaining: Vec<usize>,
    map_keys: Vec<Option<BTreeSet<String>>>,
    has_container_key: bool,
}

impl<'a> MetadataDecoder<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        MetadataDecoder {
            bytes,
            at: 0,
            remaining: Vec::new(),
            map_keys: Vec::new(),
            has_container_key: false,
        }
    }

    fn read_byte(&mut self) -> Result<u8, Failure> {
        let byte = *self.bytes.get(self.at).ok_or_else(truncated)?;
        self.at += 1;
        Ok(byte)
    }

    /// The major type and the definite-length argument of the next header.
    fn read_header(&mut self) -> Result<(u8, u128), Failure> {
        let byte = self.read_byte()?;
        let major = byte >> 5;
        let info = byte & 0x1f;
        let arg = match info {
            0..=23 => info as u128,
            24 => self.read_byte()? as u128,
            25 => {
                let first = self.read_byte()?;
                let second = self.read_byte()?;
                u16::from_be_bytes([first, second]) as u128
            }
            26 => {
                let mut bytes = [0u8; 4];
                for slot in bytes.iter_mut() {
                    *slot = self.read_byte()?;
                }
                u32::from_be_bytes(bytes) as u128
            }
            27 => {
                let mut bytes = [0u8; 8];
                for slot in bytes.iter_mut() {
                    *slot = self.read_byte()?;
                }
                u64::from_be_bytes(bytes) as u128
            }
            31 => {
                return Err(Failure::message(
                    "Indefinite-length values are outside the metadata profile.",
                ))
            }
            _ => return Err(Failure::message("Malformed CBOR header.")),
        };
        Ok((major, arg))
    }

    /// Consume `count` bytes, refusing a truncated value.
    fn take(&mut self, count: u128) -> Result<(usize, usize), Failure> {
        let start = self.at;
        let end = (start as u128)
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len() as u128)
            .ok_or_else(truncated)?;
        self.at = end as usize;
        Ok((start, end as usize))
    }

    /// Decrement the parent's remaining count and report whether this token
    /// sits at a map's key position.
    fn track_position(&mut self) -> Option<usize> {
        if self.remaining.is_empty() {
            return None;
        }
        let parent = self.remaining.len() - 1;
        let on_key = self.map_keys[parent].is_some() && self.remaining[parent] % 2 == 0;
        self.remaining[parent] -= 1;
        if on_key {
            Some(parent)
        } else {
            None
        }
    }

    fn next(&mut self) -> Result<Cbor, Failure> {
        // Close every collection whose children are exhausted.
        while self.remaining.last() == Some(&0) {
            self.remaining.pop();
            self.map_keys.pop();
        }
        let (major, arg) = self.read_header()?;
        if major == 4 || major == 5 {
            let is_map = major == 5;
            if self.track_position().is_some() {
                self.has_container_key = true;
            }
            let children = (arg as u128).saturating_mul(if is_map { 2 } else { 1 });
            if children > self.bytes.len() as u128 {
                return Err(Failure::code("collection_exceeds_bound"));
            }
            if self.remaining.len() >= MAX_DEPTH {
                return Err(Failure::admission(
                    "nesting_exceeds_profile",
                    Some(obj(vec![("max_depth", n_u64(MAX_DEPTH as u64))])),
                ));
            }
            self.map_keys
                .push(if is_map { Some(BTreeSet::new()) } else { None });
            self.remaining.push(children as usize);
            if is_map {
                let mut pairs = Vec::new();
                for _ in 0..(children as usize) / 2 {
                    let key = self.next()?;
                    let value = self.next()?;
                    pairs.push((key, value));
                }
                Ok(Cbor::Map(pairs))
            } else {
                let mut items = Vec::new();
                for _ in 0..children as usize {
                    items.push(self.next()?);
                }
                Ok(Cbor::Array(items))
            }
        } else {
            let token = match major {
                0 => Cbor::Int(arg as i128),
                1 => Cbor::Int(-1 - (arg as i128)),
                2 => {
                    let (start, end) = self.take(arg)?;
                    Cbor::Bytes(self.bytes[start..end].to_vec())
                }
                3 => {
                    let (start, end) = self.take(arg)?;
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| Failure::message("Text value is not valid UTF-8."))?
                        .to_string();
                    Cbor::Text(text)
                }
                6 => return Err(Failure::code("tag_or_float")),
                7 => match arg {
                    20 => Cbor::Bool(false),
                    21 => Cbor::Bool(true),
                    22 => Cbor::Null,
                    23 => {
                        return Err(Failure::message(
                            "Undefined values are outside the metadata profile.",
                        ))
                    }
                    25 | 26 | 27 => return Err(Failure::code("tag_or_float")),
                    _ => return Err(Failure::message("Malformed CBOR simple value.")),
                },
                _ => return Err(Failure::message("Malformed CBOR header.")),
            };
            if let Some(parent) = self.track_position() {
                let fast = fast_scalar_key(&token);
                let seen = self.map_keys[parent]
                    .as_mut()
                    .expect("a tracked key position carries a key set");
                if !seen.insert(fast) {
                    return Err(repeated_map_key_failure(&key_identity(&token)));
                }
            }
            Ok(token)
        }
    }
}

/// The collision key of a scalar map key; containers never reach it.
fn fast_scalar_key(value: &Cbor) -> String {
    match value {
        Cbor::Text(text) => format!("s:{text}"),
        Cbor::Int(number) => format!("i:{number}"),
        Cbor::Bytes(bytes) => format!("b:{}", plist::hex(bytes)),
        Cbor::Bool(true) => "T".to_string(),
        Cbor::Bool(false) => "F".to_string(),
        Cbor::Null => "N".to_string(),
        _ => unreachable!("a container key flags the parent instead"),
    }
}

fn repeated_map_key_failure(identity: &str) -> Failure {
    let identity_chars = identity.chars().count();
    let detail = if identity_chars <= 128 {
        obj(vec![("key", s(identity))])
    } else {
        obj(vec![("key_length", n_u64(identity_chars as u64))])
    };
    Failure::admission("repeated_map_key", Some(detail))
}

/// The recursive key identity: containers render sorted pair strings,
/// scalars render as their JSON scalar projection.
fn key_identity(value: &Cbor) -> String {
    match value {
        Cbor::Map(pairs) => {
            let mut rendered: Vec<String> = pairs
                .iter()
                .map(|(key, item)| format!("{}:{}", key_identity(key), key_identity(item)))
                .collect();
            rendered.sort();
            format!("{{{}}}", rendered.join(","))
        }
        Cbor::Array(items) => {
            let rendered: Vec<String> = items.iter().map(key_identity).collect();
            format!("[{}]", rendered.join(","))
        }
        scalar => json_identity(scalar),
    }
}

fn json_identity(value: &Cbor) -> String {
    match value {
        Cbor::Text(text) => {
            format!("{{\"kind\":\"text\",\"value\":{}}}", json_string(text))
        }
        Cbor::Int(number) => {
            format!(
                "{{\"kind\":\"integer\",\"value\":{}}}",
                json_string(&number.to_string())
            )
        }
        Cbor::Bytes(bytes) => {
            format!(
                "{{\"kind\":\"bytes\",\"value\":{}}}",
                json_string(&plist::hex(bytes))
            )
        }
        Cbor::Bool(value) => format!(
            "{{\"kind\":\"boolean\",\"value\":{}}}",
            if *value { "true" } else { "false" }
        ),
        Cbor::Null => "{\"kind\":\"null\"}".to_string(),
        _ => unreachable!("containers render through their own branch"),
    }
}

/// JSON.stringify's escaping, including its short control forms.
fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// validateMapKeys over a decoded map: duplicate container keys collide,
/// and every key and value is rechecked recursively.
fn validate_map(pairs: &[(Cbor, Cbor)]) -> Result<(), Failure> {
    let mut seen = BTreeSet::new();
    for (key, item) in pairs {
        let identity = key_identity(key);
        if !seen.insert(identity.clone()) {
            return Err(repeated_map_key_failure(&identity));
        }
        validate_map_value(key)?;
        validate_map_value(item)?;
    }
    Ok(())
}

fn validate_map_value(value: &Cbor) -> Result<(), Failure> {
    match value {
        Cbor::Map(pairs) => validate_map(pairs),
        Cbor::Array(items) => {
            for item in items {
                validate_map_value(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// inspectSolidityMetadata.
// ---------------------------------------------------------------------------

/// One inspection: the trailer object for the result plus the decoded pairs
/// the commitment binding reads.
struct Inspection {
    json: Json,
    status: String,
    pairs: Vec<(Cbor, Cbor)>,
}

fn trailer_json(
    status: &str,
    bytecode_offset: Option<u64>,
    cbor_bytes: Option<u64>,
    entry_rows: Vec<Json>,
    compiler_version: Option<Json>,
    diagnostic: Option<String>,
    admission: Option<Json>,
) -> Json {
    let mut fields = vec![
        ("profile", s(PROFILE)),
        ("status", s(status)),
        (
            "bytecode_offset",
            match bytecode_offset {
                Some(value) => n_u64(value),
                None => Json::Null,
            },
        ),
        (
            "cbor_bytes",
            match cbor_bytes {
                Some(value) => n_u64(value),
                None => Json::Null,
            },
        ),
        ("entries", Json::Arr(entry_rows)),
        ("compiler_version", compiler_version.unwrap_or(Json::Null)),
        (
            "diagnostic",
            match diagnostic {
                Some(text) => s(&text),
                None => Json::Null,
            },
        ),
    ];
    if let Some(admission) = admission {
        fields.push(("admission", admission));
    }
    obj(fields)
}

fn unavailable_inspection() -> Inspection {
    Inspection {
        json: trailer_json(
            "unavailable",
            None,
            None,
            Vec::new(),
            None,
            Some(UNAVAILABLE_DIAGNOSTIC.to_string()),
            None,
        ),
        status: "unavailable".to_string(),
        pairs: Vec::new(),
    }
}

fn not_decoded_inspection(offset: u64, cbor_bytes: u64, failure: Failure) -> Inspection {
    Inspection {
        json: trailer_json(
            "not-decoded",
            Some(offset),
            Some(cbor_bytes),
            Vec::new(),
            None,
            Some(failure.diagnostic),
            failure.admission,
        ),
        status: "not-decoded".to_string(),
        pairs: Vec::new(),
    }
}

fn scalar_json(value: &Cbor) -> Json {
    match value {
        Cbor::Text(text) => obj(vec![("kind", s("text")), ("value", s(text))]),
        Cbor::Int(number) => obj(vec![
            ("kind", s("integer")),
            ("value", s(&number.to_string())),
        ]),
        Cbor::Bytes(bytes) => obj(vec![
            ("kind", s("bytes")),
            ("value", s(&plist::hex(bytes))),
        ]),
        Cbor::Bool(value) => obj(vec![("kind", s("boolean")), ("value", flag(*value))]),
        Cbor::Null => obj(vec![("kind", s("null"))]),
        Cbor::Array(_) => obj(vec![
            ("kind", s("uninterpreted")),
            ("container", s("array")),
        ]),
        Cbor::Map(_) => obj(vec![
            ("kind", s("uninterpreted")),
            ("container", s("map")),
        ]),
    }
}

fn is_uninterpreted(value: &Cbor) -> bool {
    matches!(value, Cbor::Array(_) | Cbor::Map(_))
}

/// The compiler version beside the "solc" key: a three-byte release vector
/// or a non-empty prerelease text; anything else stays null.
fn compiler_version_from(pairs: &[(Cbor, Cbor)]) -> Option<Json> {
    for (key, value) in pairs {
        let name = match key {
            Cbor::Text(name) => name,
            _ => continue,
        };
        if name != "solc" {
            continue;
        }
        return match value {
            Cbor::Bytes(bytes) if bytes.len() == 3 => Some(obj(vec![
                ("representation", s("release-bytes")),
                (
                    "value",
                    s(&format!("{}.{}.{}", bytes[0], bytes[1], bytes[2])),
                ),
            ])),
            Cbor::Text(text) if !text.is_empty() => Some(obj(vec![
                ("representation", s("prerelease-text")),
                ("value", s(text)),
            ])),
            _ => None,
        };
    }
    None
}

fn inspect(bytes: &[u8]) -> Inspection {
    if bytes.len() < 3 {
        return unavailable_inspection();
    }
    let length =
        u16::from_be_bytes([bytes[bytes.len() - 2], bytes[bytes.len() - 1]]) as usize;
    if length == 0 || length > bytes.len() - 2 {
        return unavailable_inspection();
    }
    let offset = bytes.len() - 2 - length;
    if bytes[offset] >> 5 != 5 {
        return unavailable_inspection();
    }
    let selected = &bytes[offset..bytes.len() - 2];
    let mut decoder = MetadataDecoder::new(selected);
    let root = match decoder.next() {
        Ok(Cbor::Map(pairs)) => pairs,
        Ok(_) => return not_decoded_inspection(offset as u64, length as u64, Failure::code("root_not_map")),
        Err(failure) => return not_decoded_inspection(offset as u64, length as u64, failure),
    };
    if decoder.has_container_key {
        if let Err(failure) = validate_map(&root) {
            return not_decoded_inspection(offset as u64, length as u64, failure);
        }
    }
    let mut entry_rows = Vec::with_capacity(root.len());
    let mut has_uninterpreted = false;
    for (key, value) in &root {
        let key_row = scalar_json(key);
        let value_row = scalar_json(value);
        if is_uninterpreted(key) || is_uninterpreted(value) {
            has_uninterpreted = true;
        }
        entry_rows.push(obj(vec![("key", key_row), ("value", value_row)]));
    }
    let (status, diagnostic) = if has_uninterpreted {
        ("partial", Some(PARTIAL_DIAGNOSTIC.to_string()))
    } else {
        ("decoded", None)
    };
    let compiler_version = compiler_version_from(&root);
    Inspection {
        json: trailer_json(
            status,
            Some(offset as u64),
            Some(length as u64),
            entry_rows,
            compiler_version,
            diagnostic,
            None,
        ),
        status: status.to_string(),
        pairs: root,
    }
}

// ---------------------------------------------------------------------------
// decodeEvmBytecodeCarrier.
// ---------------------------------------------------------------------------

fn decode_carrier(bytes: &[u8], encoding: &str) -> Result<Vec<u8>, String> {
    if encoding == "raw" {
        return Ok(bytes.to_vec());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "Hex carrier must be valid UTF-8.")?;
    let trimmed = text
        .trim_matches(|c: char| c.is_ascii_whitespace());
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let hex_bytes = stripped.as_bytes();
    if hex_bytes.len() % 2 != 0
        || !hex_bytes
            .iter()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(
            "Hex carrier requires complete hexadecimal byte pairs, an optional 0x prefix and outer ASCII whitespace; interior separators are invalid."
                .into(),
        );
    }
    let mut out = Vec::with_capacity(hex_bytes.len() / 2);
    for pair in hex_bytes.chunks(2) {
        let pair_text = std::str::from_utf8(pair).map_err(|_| {
            "Hex carrier requires complete hexadecimal byte pairs, an optional 0x prefix and outer ASCII whitespace; interior separators are invalid."
        })?;
        out.push(
            u8::from_str_radix(pair_text, 16).map_err(|_| {
                "Hex carrier requires complete hexadecimal byte pairs, an optional 0x prefix and outer ASCII whitespace; interior separators are invalid."
            })?,
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ipfsFileMultihash.
// ---------------------------------------------------------------------------

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = (value % 128) as u8;
        value /= 128;
        if value > 0 {
            out.push(low | 0x80);
        } else {
            out.push(low);
            break;
        }
    }
    out
}

fn number_field(field: u64, value: u64) -> Vec<u8> {
    let mut out = varint(field * 8);
    out.extend(varint(value));
    out
}

fn bytes_field(field: u64, value: &[u8]) -> Vec<u8> {
    let mut out = varint(field * 8 + 2);
    out.extend(varint(value.len() as u64));
    out.extend(value);
    out
}

fn sha256_raw(data: &[u8]) -> [u8; 32] {
    let digest = plist::sha256(data);
    let mut out = [0u8; 32];
    for index in 0..32 {
        out[index] = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .expect("plist::sha256 emits well-formed lowercase hex");
    }
    out
}

fn multihash(node: &[u8]) -> Vec<u8> {
    let mut out = vec![0x12, 0x20];
    out.extend(sha256_raw(node));
    out
}

struct Leaf {
    hash: Vec<u8>,
    node_len: usize,
    data_len: usize,
}

fn leaf(data: &[u8]) -> Leaf {
    let mut unixfs = number_field(1, 2);
    if !data.is_empty() {
        unixfs.extend(bytes_field(2, data));
    }
    unixfs.extend(number_field(3, data.len() as u64));
    let node = bytes_field(1, &unixfs);
    Leaf {
        hash: multihash(&node),
        node_len: node.len(),
        data_len: data.len(),
    }
}

/// The IPFS UnixFS multihash of a file's exact bytes, or None when the file
/// is larger than the chunked link tree can express.
fn ipfs_file_multihash_hex(content: &[u8]) -> Option<String> {
    if content.len() > IPFS_MAX_FILE_BYTES {
        return None;
    }
    if content.len() <= CHUNK_BYTES {
        return Some(plist::hex(&leaf(content).hash));
    }
    let mut leaves: Vec<Leaf> = Vec::new();
    let mut start = 0;
    while start < content.len() {
        let end = (start + CHUNK_BYTES).min(content.len());
        leaves.push(leaf(&content[start..end]));
        start = end;
    }
    let mut node: Vec<u8> = Vec::new();
    for entry in &leaves {
        let mut link_body = bytes_field(1, &entry.hash);
        link_body.extend(bytes_field(2, &[]));
        link_body.extend(number_field(3, entry.node_len as u64));
        node.extend(bytes_field(2, &link_body));
    }
    let mut unixfs = number_field(1, 2);
    unixfs.extend(number_field(3, content.len() as u64));
    for entry in &leaves {
        unixfs.extend(number_field(4, entry.data_len as u64));
    }
    node.extend(bytes_field(1, &unixfs));
    Some(plist::hex(&multihash(&node)))
}

// ---------------------------------------------------------------------------
// bindMetadataCommitment.
// ---------------------------------------------------------------------------

fn is_1220_commitment(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 68
        && &value[0..4] == "1220"
        && bytes[4..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn unverified(reason: &str, scheme: Option<&str>, recorded: Option<&str>) -> Json {
    obj(vec![
        ("status", s("unverified")),
        ("reason", s(reason)),
        (
            "scheme",
            match scheme {
                Some(value) => s(value),
                None => Json::Null,
            },
        ),
        (
            "recorded",
            match recorded {
                Some(value) => s(value),
                None => Json::Null,
            },
        ),
        ("computed", Json::Null),
    ])
}

fn bind_metadata_commitment(inspection: &Inspection, metadata: &[u8]) -> Json {
    if inspection.status != "decoded" && inspection.status != "partial" {
        return unverified("no_decoded_trailer", None, None);
    }
    let mut commitments: Vec<(&str, &Cbor)> = Vec::new();
    for (key, value) in &inspection.pairs {
        if let Cbor::Text(name) = key {
            if let Some(scheme) = SCHEMES.iter().find(|candidate| *candidate == name) {
                commitments.push((scheme, value));
            }
        }
    }
    let (scheme, value) = match commitments.first() {
        Some(commitment) => *commitment,
        None => return unverified("no_commitment", None, None),
    };
    if commitments.len() > 1 {
        return unverified("multiple_commitments", None, None);
    }
    let recorded = match value {
        Cbor::Bytes(bytes) => Some(plist::hex(bytes)),
        _ => None,
    };
    if scheme != "ipfs" {
        return unverified("unsupported_scheme", Some(scheme), recorded.as_deref());
    }
    let recorded_hex = match recorded.as_deref() {
        Some(value) if is_1220_commitment(value) => value,
        _ => return unverified("unrecognized_commitment", Some(scheme), recorded.as_deref()),
    };
    let computed = match ipfs_file_multihash_hex(metadata) {
        Some(hash) => hash,
        None => {
            return unverified(
                "metadata_exceeds_admitted_size",
                Some(scheme),
                Some(recorded_hex),
            )
        }
    };
    obj(vec![
        (
            "status",
            s(if computed == *recorded_hex { "match" } else { "mismatch" }),
        ),
        ("reason", Json::Null),
        ("scheme", s("ipfs")),
        ("recorded", s(recorded_hex)),
        ("computed", s(&computed)),
    ])
}

// ---------------------------------------------------------------------------
// verify_solidity_metadata.
// ---------------------------------------------------------------------------

pub fn run(args: &Json) -> Out {
    let path = super::require_text(args, "path")?;
    if !path.starts_with('/') {
        return Err(format!("path must be an absolute path: {path}"));
    }
    let metadata_path = super::require_text(args, "metadata_path")?;
    if !metadata_path.starts_with('/') {
        return Err(format!(
            "metadata_path must be an absolute path: {metadata_path}"
        ));
    }
    let encoding = super::require_text(args, "encoding")?;
    if encoding != "raw" && encoding != "hex" {
        return Err(format!("encoding must be raw or hex, found {encoding}"));
    }
    let max_file_bytes =
        super::opt_i64(args, "max_file_bytes", DEFAULT_MAX_FILE_BYTES, 1, i64::MAX)?;
    let max_metadata_bytes = super::opt_i64(
        args,
        "max_metadata_bytes",
        DEFAULT_MAX_METADATA_BYTES,
        1,
        i64::MAX,
    )?;

    let carrier = plist::read_bytes(&path, max_file_bytes as usize)?;
    let code = decode_carrier(&carrier, &encoding)?;
    let metadata = plist::read_bytes(&metadata_path, max_metadata_bytes as usize)?;
    let inspection = inspect(&code);
    let binding = bind_metadata_commitment(&inspection, &metadata);
    let limitations: Vec<String> = LIMITATIONS.iter().map(|item| (*item).to_string()).collect();
    Ok(obj(vec![
        (
            "artifact",
            obj(vec![
                ("path", s(&path)),
                ("sha256", s(&plist::sha256(&carrier))),
                ("bytes", n_u64(carrier.len() as u64)),
                ("encoding", s(&encoding)),
            ]),
        ),
        (
            "bytecode",
            obj(vec![
                ("sha256", s(&plist::sha256(&code))),
                ("bytes", n_u64(code.len() as u64)),
            ]),
        ),
        (
            "metadata_file",
            obj(vec![
                ("path", s(&metadata_path)),
                ("sha256", s(&plist::sha256(&metadata))),
                ("bytes", n_u64(metadata.len() as u64)),
            ]),
        ),
        ("trailer", inspection.json),
        ("binding", binding),
        ("limitations", strings(&limitations)),
    ]))
}