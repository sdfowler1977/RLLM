//! Self-contained Java, Android bytecode, and native decompilation routes.
#![allow(dead_code)]

use crate::{Json, JsonObject};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, String>;

pub const TOOLS: &[&str] = &[
    "decompile_jeb_item",
    "inspect_jeb_client",
    "list_jeb_units",
    "open_jeb_project",
    "batch_decompile",
    "decompile_all",
    "inspect_apktool_client",
    "federation_certify",
];

#[path = "decompiler_client/project.rs"]
mod project;
#[path = "decompiler_client/java_debug.rs"]
mod java_debug;
#[path = "decompiler_client/pdb.rs"]
mod pdb;
#[path = "decompiler_client/decompiler.rs"]
mod decompiler;
#[path = "decompiler_client/export.rs"]
mod export;
#[path = "decompiler_client/mcp_transport.rs"]
mod mcp_transport;
#[path = "decompiler_client/federation.rs"]
mod federation;

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "inspect_jeb_client" => inspect_client(args),
        "open_jeb_project" => {
            let path = optional_text(args, "path")?;
            if path.is_some_and(|path| std::path::Path::new(path).exists()) {
                project::open(args)
            } else if path.is_some_and(|path| !path.is_empty() && !path.contains('\0')) {
                mcp_transport::call(tool, args)
            } else {
                project::open(args)
            }
        }
        "list_jeb_units" => {
            if project::current().is_ok() { project::list_units(args) } else { mcp_transport::call(tool, args) }
        }
        "decompile_jeb_item" => {
            if project::current().is_ok() { decompiler::decompile_item(args) } else { mcp_transport::call(tool, args) }
        }
        "batch_decompile" => export::batch(args),
        "decompile_all" => {
            use crate::evidence_bundle::admission;
            let fields = as_object(args)?;
            let resume = match fields.get("resume") {
                None => false,
                Some(Json::Bool(value)) => *value,
                Some(_) => return Err("resume must be a boolean".into()),
            };
            if let Ok(directory) = required_text(args, "output_directory") {
                if std::path::Path::new(directory).exists() && !resume {
                    let message = "Output directory already exists. Pass resume to continue an export that matches this target and analysis profile.";
                    return Err(admission::invalid_input(
                        "decompile_all",
                        message,
                        vec![admission::issue(
                            admission::text_path(&["output_directory"]),
                            "invalid_value",
                            Some(message),
                            None,
                            None,
                        )],
                        None,
                    ));
                }
            }
            export::all(args)
        }
        "inspect_apktool_client" => project::inspect_android_client(args),
        "federation_certify" => federation::consume_and_certify(args),
        other => Err(format!("unknown operation {other}")),
    }
}

crate::register_lane!(TOOLS, call);

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn inspect_client(args: &Json) -> Result<Json> {
    reject_unknown(as_object(args)?, &[])?;
    static STARTED: OnceLock<u64> = OnceLock::new();
    let startup = *STARTED.get_or_init(|| {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    });
    let engine = object(vec![
        ("name", text("REA in-process analysis")),
        ("version", Json::Null),
        ("endpoint", text("in-process")),
        ("gui_client", Json::Bool(false)),
    ]);
    let normalized = object(vec![
        ("engine", engine),
        ("startup_ts", number(startup)),
        ("message", text("The REA in-process analysis provider is ready.")),
    ]);
    let raw = object(vec![
        ("success", Json::Bool(true)),
        ("version", Json::Null),
        ("gui_client", Json::Bool(false)),
        ("startup_ts", number(startup)),
        ("message", text("The REA in-process analysis provider is ready.")),
    ]);
    Ok(evidence_result(
        "inspect_jeb_client",
        object(Vec::new()),
        raw,
        normalized,
        None,
        false,
        vec!["Analysis runs in-process against local files.".into()],
    ))
}

pub(super) fn engine(version: Option<&str>) -> Json {
    object(vec![
        ("name", text("REA in-process analysis")),
        ("version", version.map(text).unwrap_or(Json::Null)),
        ("endpoint", text("in-process")),
        ("gui_client", Json::Bool(false)),
    ])
}

pub(super) fn evidence_result(
    tool: &str,
    parameters: Json,
    raw: Json,
    normalized: Json,
    version: Option<String>,
    derived: bool,
    limitations: Vec<String>,
) -> Json {
    let (provider_id, provider_name) = match tool {
        "inspect_apktool_client" => ("rea-local-android", "REA Android package reader"),
        "batch_decompile" => ("rea-local-workflow", "REA local decompilation workflow"),
        _ => ("rea-local-analysis", "REA in-process analysis"),
    };
    let provider = object(vec![
        ("id", text(provider_id)),
        ("name", text(provider_name)),
        ("version", version.map(text).unwrap_or(Json::Null)),
    ]);
    let path = get(&raw, "path").text().ok();
    let digest = get(&raw, "sha256").text().ok();
    let identity = if path.is_some() || digest.is_some() {
        let mut fields = vec![("kind", text("file")), ("reason", text("observed-local-file"))];
        if let Some(value) = digest { fields.push(("sha256", text(value))); }
        object(fields)
    } else {
        object(vec![("kind", text("unknown")), ("reason", text("not-observed"))])
    };
    let subject_name = path.and_then(|value| std::path::Path::new(value).file_name()?.to_str().map(str::to_owned));
    let subject = object(vec![
        ("identity", identity.clone()),
        ("name", subject_name.map(text).unwrap_or(Json::Null)),
        ("local_path", path.map(text).unwrap_or(Json::Null)),
    ]);
    let confidence = if derived { "derived" } else { "observed" };
    let limit_json = Json::Arr(limitations.iter().map(|value| text(value.as_str())).collect());
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // that reads the record back on one derivation, so the record this
    // producer publishes is a record the canonical verifier accepts.
    crate::evidence_bundle::seal_evidence_record(object(vec![
        ("evidence_format", number(2)),
        ("subject", subject),
        ("provider", provider),
        ("analysis_profile", Json::Null),
        ("predicate_type", text("rea.analysis")),
        ("operation", text(tool)),
        ("parameters", parameters),
        ("raw_result", raw),
        ("normalized_result", normalized),
        ("confidence", text(confidence)),
        ("authority", text("analyst-inference")),
        ("environment", Json::Null),
        ("limitations", limit_json),
        ("relationship_coverage", Json::Null),
        ("locations", Json::Arr(Vec::new())),
        ("evidence_links", Json::Arr(Vec::new())),
    ]))
}

pub(super) fn parse_json(input: &str) -> Result<Json> {
    struct Parser<'a> { bytes: &'a [u8], at: usize }
    impl<'a> Parser<'a> {
        fn ws(&mut self) { while self.bytes.get(self.at).is_some_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t')) { self.at += 1; } }
        fn take(&mut self, byte: u8) -> bool { self.ws(); if self.bytes.get(self.at) == Some(&byte) { self.at += 1; true } else { false } }
        fn value(&mut self) -> Result<Json> {
            self.ws();
            match self.bytes.get(self.at).copied() {
                Some(b'n') => self.literal(b"null", Json::Null),
                Some(b't') => self.literal(b"true", Json::Bool(true)),
                Some(b'f') => self.literal(b"false", Json::Bool(false)),
                Some(b'"') => Ok(Json::Str(self.string()?)),
                Some(b'[') => { self.at += 1; let mut values = Vec::new(); if self.take(b']') { return Ok(Json::Arr(values)); } loop { values.push(self.value()?); if self.take(b']') { break; } if !self.take(b',') { return Err("Invalid JSON array".into()); } } Ok(Json::Arr(values)) },
                Some(b'{') => { self.at += 1; let mut values = JsonObject::new(); if self.take(b'}') { return Ok(Json::Obj(values)); } loop { self.ws(); if self.bytes.get(self.at) != Some(&b'"') { return Err("Invalid JSON object key".into()); } let key = self.string()?; if !self.take(b':') { return Err("Invalid JSON object".into()); } let value = self.value()?; values.insert(key, value); if self.take(b'}') { break; } if !self.take(b',') { return Err("Invalid JSON object".into()); } } Ok(Json::Obj(values)) },
                Some(b'-' | b'0'..=b'9') => self.number(),
                _ => Err("Invalid JSON value".into()),
            }
        }
        fn literal(&mut self, word: &[u8], value: Json) -> Result<Json> { let end = self.at.checked_add(word.len()).ok_or("Invalid JSON literal")?; if self.bytes.get(self.at..end) != Some(word) { return Err("Invalid JSON literal".into()); } self.at = end; Ok(value) }
        fn number(&mut self) -> Result<Json> { let start = self.at; if self.bytes.get(self.at) == Some(&b'-') { self.at += 1; } match self.bytes.get(self.at) { Some(b'0') => self.at += 1, Some(b'1'..=b'9') => while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; }, _ => return Err("Invalid JSON number".into()) } if self.bytes.get(self.at) == Some(&b'.') { self.at += 1; let begin = self.at; while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } if begin == self.at { return Err("Invalid JSON number".into()); } } if self.bytes.get(self.at).is_some_and(|byte| matches!(byte, b'e' | b'E')) { self.at += 1; if self.bytes.get(self.at).is_some_and(|byte| matches!(byte, b'+' | b'-')) { self.at += 1; } let begin = self.at; while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } if begin == self.at { return Err("Invalid JSON number".into()); } } Ok(Json::Num(std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| "Invalid JSON number")?.into())) }
        fn string(&mut self) -> Result<String> { if !self.take(b'"') { return Err("Invalid JSON string".into()); } let mut out = String::new(); let mut plain = self.at; loop { let byte = *self.bytes.get(self.at).ok_or("Unterminated JSON string")?; if byte == b'"' { out.push_str(std::str::from_utf8(&self.bytes[plain..self.at]).map_err(|_| "Invalid UTF-8 in JSON string")?); self.at += 1; return Ok(out); } if byte == b'\\' { out.push_str(std::str::from_utf8(&self.bytes[plain..self.at]).map_err(|_| "Invalid UTF-8 in JSON string")?); self.at += 1; let escaped = *self.bytes.get(self.at).ok_or("Invalid JSON escape")?; self.at += 1; match escaped { b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'), b'b' => out.push('\u{8}'), b'f' => out.push('\u{c}'), b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'), b'u' => { let first = self.hex4()?; let scalar = if (0xd800..=0xdbff).contains(&first) { if self.bytes.get(self.at..self.at + 2) != Some(b"\\u") { return Err("Unpaired high surrogate in JSON string".into()); } self.at += 2; let second = self.hex4()?; if !(0xdc00..=0xdfff).contains(&second) { return Err("Invalid surrogate pair in JSON string".into()); } 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00) } else if (0xdc00..=0xdfff).contains(&first) { return Err("Unpaired low surrogate in JSON string".into()); } else { first }; out.push(char::from_u32(scalar).ok_or("Invalid Unicode scalar")?); }, _ => return Err("Invalid JSON escape".into()) } plain = self.at; } else if byte < 0x20 { return Err("Unescaped control character in JSON string".into()); } else { self.at += 1; } } }
        fn hex4(&mut self) -> Result<u32> { let end = self.at.checked_add(4).ok_or("Invalid Unicode escape")?; let digits = self.bytes.get(self.at..end).ok_or("Short Unicode escape")?; let mut result = 0u32; for &byte in digits { let digit = match byte { b'0'..=b'9' => u32::from(byte-b'0'), b'a'..=b'f' => u32::from(byte-b'a'+10), b'A'..=b'F' => u32::from(byte-b'A'+10), _ => return Err("Invalid Unicode escape".into()) }; result = result*16+digit; } self.at=end; Ok(result) }
    }
    let mut parser = Parser { bytes: input.as_bytes(), at: 0 };
    let result = parser.value()?; parser.ws(); if parser.at != parser.bytes.len() { return Err("Trailing JSON data".into()); } Ok(result)
}


pub(super) fn sha256_hex(input: &[u8]) -> String {
    const K:[u32;64]=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h=[0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]; let bits=(input.len() as u64).wrapping_mul(8); let size=((input.len()+9+63)/64)*64; let mut data=Vec::with_capacity(size); data.extend_from_slice(input); data.push(0x80); data.resize(size-8,0); data.extend_from_slice(&bits.to_be_bytes());
    for block in data.chunks_exact(64){let mut w=[0u32;64];for(i,chunk)in block.chunks_exact(4).take(16).enumerate(){w[i]=u32::from_be_bytes(chunk.try_into().unwrap_or([0;4]));}for i in 16..64{let s0=w[i-15].rotate_right(7)^w[i-15].rotate_right(18)^(w[i-15]>>3);let s1=w[i-2].rotate_right(17)^w[i-2].rotate_right(19)^(w[i-2]>>10);w[i]=w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);}let(mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut z)=(h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);for i in 0..64{let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);let ch=(e&f)^(!e&g);let t1=z.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);let maj=(a&b)^(a&c)^(b&c);let t2=s0.wrapping_add(maj);(z,g,f,e,d,c,b,a)=(g,f,e,d.wrapping_add(t1),c,b,a,t1.wrapping_add(t2));}for(slot,add)in h.iter_mut().zip([a,b,c,d,e,f,g,z]){*slot=slot.wrapping_add(add);}}
    h.iter().map(|value|format!("{value:08x}")).collect()
}

pub(super) fn as_object(value: &Json) -> Result<&BTreeMap<String, Json>> { match value { Json::Obj(fields)=>Ok(std::ops::Deref::deref(fields)), _=>Err("expected an object".into()) } }
pub(super) fn reject_unknown(fields: &BTreeMap<String, Json>, allowed: &[&str]) -> Result<()> { for key in fields.keys(){if !allowed.contains(&key.as_str()){return Err(format!("unknown field {key}"));}} Ok(()) }
pub(super) fn required_text<'a>(value: &'a Json, key: &str) -> Result<&'a str> { match value.get(key){Ok(Json::Str(text))=>Ok(text),Ok(_)=>Err(format!("{key} must be text")),Err(_)=>Err(format!("missing {key}"))} }
pub(super) fn optional_text<'a>(value: &'a Json, key: &str) -> Result<Option<&'a str>> { match value.get(key){Ok(Json::Str(text))=>Ok(Some(text)),Ok(_)=>Err(format!("{key} must be text")),Err(_)=>Ok(None)} }
pub(super) fn nonnegative_integer(value: &Json) -> Option<u64> { match value { Json::Num(value) if !value.starts_with('-')&&!value.chars().any(|ch|matches!(ch,'.'|'e'|'E'))=>value.parse::<u64>().ok(), _=>None } }
pub(super) fn get<'a>(value: &'a Json, key: &str) -> &'a Json { static NULL: Json=Json::Null; match value { Json::Obj(fields)=>fields.get(key).unwrap_or(&NULL), _=>&NULL } }
pub(super) fn object(fields: Vec<(&str, Json)>) -> Json { Json::Obj(fields.into_iter().map(|(key,value)|(key.to_string(),value)).collect()) }
pub(super) fn empty_object() -> Json { Json::Obj(JsonObject::new()) }
pub(super) fn text(value: impl Into<String>) -> Json { Json::Str(value.into()) }
pub(super) fn number(value: u64) -> Json { Json::Num(value.to_string()) }
