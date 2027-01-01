//! Built-in firmware, kernel, filesystem-journal, crash, unwind, and GPU readers.
#![allow(dead_code)]

use crate::Json::{self, Arr, Bool, Null, Num, Obj, Str};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read,Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const TOOLS: &[&str] = &[
    "extract_uefi_firmware",
    "inspect_uefi_firmware",
    "inspect_uefi_nvram",
    "inspect_kernel_build_config",
    "inspect_kernel_module",
    "inspect_ntfs_journal",
    "inspect_recorded_crash",
    "inspect_elf_unwind_ranges",
    "inspect_gpu_code_objects",
];

const UEFI_MAX_BYTES: u64 = 128 * 1024 * 1024;
const FILE_MAX_BYTES: u64 = 512 * 1024 * 1024;
const NVAR_RECORD_LIMIT: usize = 100_000;
static GPU_RETAINED: OnceLock<Mutex<BTreeMap<String,(Json,Json)>>> = OnceLock::new();

fn gpu_retained_key(path:&str,digest:&str,args:&Json)->String{
    let map=fields(args).map(|v|v.clone()).unwrap_or_default();
    let selected=jobj(["analysis","object_ids","targets"].iter().map(|key|(*key,map.get(*key).cloned().unwrap_or(Null))).collect());
    format!("{path}\0{digest}\0{}",selected.string())
}
fn gpu_retain(parent:&Json,report:&Json,key:String){
    let bytes=parent.string().len().saturating_add(report.string().len());if bytes>16*1024*1024{return;}
    let cache=GPU_RETAINED.get_or_init(||Mutex::new(BTreeMap::new()));let mut rows=cache.lock().unwrap_or_else(|poison|poison.into_inner());
    rows.insert(key,(parent.clone(),report.clone()));while rows.len()>4{let Some(first)=rows.keys().next().cloned()else{break};rows.remove(&first);}
}
fn gpu_recall(key:&str)->Option<(Json,Json)>{
    GPU_RETAINED.get().and_then(|cache|cache.lock().ok().and_then(|rows|rows.get(key).cloned()))
}

#[path = "firmware_kernel/uefi.rs"]
mod uefi;
#[path = "firmware_kernel/kernel_config.rs"]
mod kernel_config;
#[path = "firmware_kernel/unwind.rs"]
mod unwind;
#[path = "firmware_kernel/ptx.rs"]
mod ptx;
#[path = "firmware_kernel/gpu_codec.rs"]
mod gpu_codec;
#[path = "firmware_kernel/gpu_view.rs"]
mod gpu_view;
#[path = "firmware_kernel/gpu_bundle.rs"]
mod gpu_bundle;
#[path = "firmware_kernel/kernel_module.rs"]
pub(crate) mod kernel_module;

pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "extract_uefi_firmware" => {
            use crate::evidence_bundle::admission;
            if let Ok(Some(output)) = optional_text(args, "output_directory") {
                if Path::new(&output).exists() {
                    return Err(admission::analysis_input(
                        "extract_uefi_firmware",
                        vec![admission::issue(
                            admission::text_path(&["path"]),
                            "invalid_format",
                            Some("Output root already exists"),
                            None,
                            None,
                        )],
                        None,
                    ));
                }
            }
            extract_uefi_firmware(args)
        }
        "inspect_uefi_firmware" => inspect_uefi_firmware(args),
        "inspect_uefi_nvram" => inspect_uefi_nvram(args),
        "inspect_kernel_build_config" => inspect_kernel_build_config(args),
        "inspect_kernel_module" => inspect_kernel_module(args),
        "inspect_ntfs_journal" => inspect_ntfs_journal(args),
        "inspect_recorded_crash" => inspect_recorded_crash(args),
        "inspect_elf_unwind_ranges" => inspect_elf_unwind_ranges(args),
        "inspect_gpu_code_objects" => inspect_gpu_code_objects(args),
        other => Err(format!("Unknown firmware/kernel tool {other}")),
    }
}

fn jobj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn jstr(v: impl AsRef<str>) -> Json { Str(v.as_ref().to_string()) }
fn jnum(v: u64) -> Json { Num(v.to_string()) }
fn jint(v: i64) -> Json { Num(v.to_string()) }
fn jbool(v: bool) -> Json { Bool(v) }

fn fields(value: &Json) -> Result<&BTreeMap<String, Json>, String> {
    match value { Obj(map) => Ok(map), _ => Err("Expected object".into()) }
}
fn strict_keys(value: &Json, allowed: &[&str]) -> Result<(), String> {
    let map = fields(value)?;
    for key in map.keys() {
        if !allowed.iter().any(|known| *known == key) {
            return Err(format!("Unrecognized key: {key}"));
        }
    }
    Ok(())
}
fn required_text(value: &Json, key: &str) -> Result<String, String> {
    let item = value.get(key)?;
    let text = item.text()?;
    if text.is_empty() || text.contains('\0') { return Err(format!("Invalid {key}")); }
    Ok(text.to_string())
}
fn optional_text(value: &Json, key: &str) -> Result<Option<String>, String> {
    match fields(value)?.get(key) {
        None => Ok(None),
        Some(Json::Str(s)) if !s.contains('\0') => Ok(Some(s.clone())),
        Some(_) => Err(format!("Expected text for {key}")),
    }
}
fn optional_nullable_text(value:&Json,key:&str)->Result<Option<String>,String>{match fields(value)?.get(key){None|Some(Null)=>Ok(None),Some(Json::Str(s)) if !s.contains('\0')=>Ok(Some(s.clone())),Some(_)=>Err(format!("Expected text or null for {key}"))}}
fn optional_bool(value: &Json, key: &str, default: bool) -> Result<bool, String> {
    match fields(value)?.get(key) { None => Ok(default), Some(Json::Bool(v)) => Ok(*v), Some(_) => Err(format!("Expected boolean for {key}")) }
}
fn as_u64(value: &Json, key: &str) -> Result<u64, String> {
    match value.get(key)? {
        Num(raw) => raw.parse::<u64>().map_err(|_| format!("Invalid integer for {key}")),
        _ => Err(format!("Expected integer for {key}")),
    }
}
fn optional_u64(value: &Json, key: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    let parsed = match fields(value)?.get(key) { None => default, Some(Num(raw)) => raw.parse::<u64>().map_err(|_| format!("Invalid integer for {key}"))?, Some(_) => return Err(format!("Expected integer for {key}")) };
    if parsed < min || parsed > max { return Err(format!("{key} must be between {min} and {max}")); }
    Ok(parsed)
}
fn text_array(value: &Json, key: &str) -> Result<Vec<String>, String> {
    let Some(v) = fields(value)?.get(key) else { return Ok(Vec::new()); };
    let items = v.array()?;
    items.iter().map(|item| item.text().map(str::to_string)).collect()
}
fn require_absolute(path: &str, label: &str) -> Result<(), String> {
    if !Path::new(path).is_absolute() { return Err(format!("{label} must be an absolute local path")); }
    Ok(())
}
fn read_bounded(path: &str, max: u64) -> Result<Vec<u8>, String> {
    require_absolute(path, "path")?;
    let before = fs::metadata(path).map_err(|e| format!("Could not inspect {path}: {e}"))?;
    if !before.is_file() { return Err(format!("Selected path is not a regular file: {path}")); }
    if before.len() > max { return Err(format!("Selected file is {} bytes; max_file_bytes is {max}", before.len())); }
    let bytes = fs::read(path).map_err(|e| format!("Could not read {path}: {e}"))?;
    let after = fs::metadata(path).map_err(|e| format!("Could not recheck {path}: {e}"))?;
    if bytes.len() as u64 != before.len() || after.len() != before.len() || after.modified().ok() != before.modified().ok() {
        return Err(format!("Selected file changed while it was being read: {path}"));
    }
    Ok(bytes)
}
fn range(offset: usize, bytes: usize) -> Json { jobj(vec![("offset", jnum(offset as u64)), ("bytes", jnum(bytes as u64))]) }
fn hex_u64(v: u64) -> String { format!("0x{v:x}") }
fn hex_bytes(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn latin1(bytes: &[u8]) -> String { bytes.iter().map(|b| char::from(*b)).collect() }
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (a << 16) | (b << 8) | c;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut data = input.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = [0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for block in data.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(block[i*4..i*4+4].try_into().unwrap()); }
        for i in 16..64 {
            let a = w[i-15]; let b = w[i-2];
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        for (slot, value) in h.iter_mut().zip([a,b,c,d,e,f,g,hh]) { *slot = slot.wrapping_add(value); }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

fn evidence(operation: &str, path: &str, digest: &str, format: &str, result: Json, parameters: Json, limitations: Vec<String>, locations: Vec<Json>) -> Json {
    let name = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or("artifact");
    let identity = jobj(vec![("format", jstr(format)), ("kind", jstr("file")), ("sha256", jstr(digest))]);
    let subject = jobj(vec![("identity", identity), ("local_path", jstr(path)), ("name", jstr(name))]);
    let limitations_json = Arr(limitations.iter().cloned().map(Str).collect());
    let locations = Arr(locations);
    let provider = jobj(vec![("id", jstr("local-firmware-kernel")), ("name", jstr("Local firmware and kernel parser")), ("version", Null)]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    crate::evidence_bundle::seal_evidence_record(jobj(vec![
        ("analysis_profile", Null), ("authority", jstr("shipped-artifact")), ("caller_input_path", jstr(path)),
        ("confidence", jstr("observed")), ("environment", environment()), ("evidence_format", jnum(2)),
        ("evidence_links", Arr(Vec::new())), ("limitations", limitations_json),
        ("locations", locations), ("normalized_result", result), ("operation", jstr(operation)),
        ("parameters", parameters), ("predicate_type", jstr("analysis")), ("provider", provider),
        ("raw_result", Null), ("relationship_coverage", Null), ("subject", subject),
    ]))
}
fn environment() -> Json {
    jobj(vec![("architecture", jstr(std::env::consts::ARCH)), ("id", jstr("local")), ("isolation", jstr("process")), ("platform", jstr(std::env::consts::OS))])
}
fn artifact(path: &str, bytes: &[u8]) -> Json {
    jobj(vec![("path", jstr(path)), ("sha256", jstr(sha256_hex(bytes))), ("bytes", jnum(bytes.len() as u64))])
}

fn read_u16(bytes: &[u8], offset: usize, le: bool) -> Option<u16> {
    let pair: [u8;2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if le { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) })
}
fn read_u32(bytes: &[u8], offset: usize, le: bool) -> Option<u32> {
    let a: [u8;4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
}
fn read_u64(bytes: &[u8], offset: usize, le: bool) -> Option<u64> {
    let a: [u8;8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
}
fn guid_le(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 { return None; }
    Some(format!("{:08x}-{:04x}-{:04x}-{}-{}",
        u32::from_le_bytes(bytes[0..4].try_into().ok()?), u16::from_le_bytes(bytes[4..6].try_into().ok()?),
        u16::from_le_bytes(bytes[6..8].try_into().ok()?), hex_bytes(&bytes[8..10]), hex_bytes(&bytes[10..16])))
}

#[derive(Clone)]
struct NvarEntry { offset: usize, name: Option<String>, next: u32, attributes: u8, guid_index: Option<u8>, guid: Option<String>, data_offset: usize, data_length: usize, end: usize }
enum NvarRecord { End, Limited, Invalid, Inactive(usize), Malformed(usize), Active(NvarEntry) }
fn nvar_record(image: &[u8], offset: usize, end: usize, used: &mut usize) -> NvarRecord {
    if offset.checked_add(4).map_or(true, |e| e > end) || image.get(offset..offset+4) != Some(b"NVAR") { return NvarRecord::End; }
    *used += 1;
    if *used > NVAR_RECORD_LIMIT { return NvarRecord::Limited; }
    if offset.checked_add(10).map_or(true, |e| e > end) { return NvarRecord::Invalid; }
    let Some(size) = read_u16(image, offset + 4, true).map(usize::from) else { return NvarRecord::Invalid; };
    let Some(entry_end) = offset.checked_add(size) else { return NvarRecord::Invalid; };
    if size < 10 || entry_end > end { return NvarRecord::Invalid; }
    let attrs = image[offset + 9];
    if attrs & 0x80 == 0 { return NvarRecord::Inactive(entry_end); }
    if size < 11 { return NvarRecord::Malformed(entry_end); }
    let next = u16::from_le_bytes([image[offset+6], image[offset+7]]) as u32 | ((image[offset+8] as u32) << 16);
    let body_start = offset + 10;
    let mut data_end = entry_end;
    if attrs & 0x10 != 0 {
        if entry_end - body_start < 3 { return NvarRecord::Malformed(entry_end); }
        let ext = read_u16(image, entry_end - 2, true).unwrap_or(0) as usize;
        if ext < 3 || ext > entry_end - body_start { return NvarRecord::Malformed(entry_end); }
        data_end -= ext;
    }
    let mut name = None; let mut guid = None; let mut guid_index = None; let mut data_offset = body_start;
    if attrs & 0x08 == 0 {
        let inline = attrs & 0x04 != 0;
        let mut cursor = body_start + if inline { 16 } else { 1 };
        let width = if attrs & 0x02 != 0 { 1 } else { 2 };
        let mut units: Vec<u16> = Vec::new();
        let mut valid = true;
        while cursor + width <= data_end {
            let unit = if width == 1 { image[cursor] as u16 } else { read_u16(image,cursor,true).unwrap_or(0) };
            cursor += width;
            if unit == 0 { break; }
            if (width == 1 && !(0x20..=0x7e).contains(&unit)) || (width == 2 && (unit < 0x20 || (0xd800..=0xdfff).contains(&unit))) { valid=false; break; }
            units.push(unit);
        }
        if !valid || units.is_empty() || cursor > data_end || image.get(cursor-width..cursor) != Some(if width==1 { &[0u8][..] } else { &[0u8,0u8][..] }) { return NvarRecord::Malformed(entry_end); }
        if width == 1 { name = String::from_utf16(&units).ok(); }
        else { name = String::from_utf16(&units).ok(); }
        if inline { guid = guid_le(&image[body_start..body_start+16]); } else { guid_index = image.get(body_start).copied(); }
        data_offset = cursor;
    }
    if data_offset > data_end { return NvarRecord::Malformed(entry_end); }
    NvarRecord::Active(NvarEntry { offset, name, next, attributes: attrs, guid_index, guid, data_offset, data_length: data_end-data_offset, end: entry_end })
}
fn nvar_search_successor(image: &[u8], offset: usize, end: usize, used: &mut usize) -> NvarRecord {
    let remain = end.saturating_sub(offset);
    if remain > 0 && remain < 4 && image.get(offset..end) == Some(&b"NVAR"[..remain]) {
        *used += 1;
        if *used > NVAR_RECORD_LIMIT { NvarRecord::Limited } else { NvarRecord::Invalid }
    } else { nvar_record(image, offset, end, used) }
}

#[derive(Clone)]
struct FlatNvar { entry: NvarEntry, depth: usize, parent: Option<usize> }
fn nvar_omission(limitations:&mut Vec<String>,partial:&mut bool,message:String){
    *partial=true;if limitations.len()<512{limitations.push(message);}
}
fn collect_nvar(image: &[u8], first: NvarEntry, frame_end:usize, scope_depth: usize, parent: Option<usize>, max_depth: usize, used: &mut usize, out: &mut Vec<FlatNvar>, limitations: &mut Vec<String>, partial: &mut bool) -> usize {
    let mut cursor=first.offset;let mut current=NvarRecord::Active(first);
    loop {
        match current {
            NvarRecord::End=>return cursor,
            NvarRecord::Limited=>{nvar_omission(limitations,partial,format!("Structural record limit {NVAR_RECORD_LIMIT} reached at NVAR candidate 0x{cursor:x}."));return cursor;},
            NvarRecord::Invalid=>{nvar_omission(limitations,partial,format!("NVAR record at 0x{cursor:x} has an incomplete or invalid extent."));return cursor;},
            NvarRecord::Malformed(end)=>{nvar_omission(limitations,partial,format!("NVAR record at 0x{cursor:x} has malformed variable data."));cursor=end;current=nvar_search_successor(image,cursor,frame_end,used);},
            NvarRecord::Inactive(end)=>{cursor=end;current=nvar_search_successor(image,cursor,frame_end,used);},
            NvarRecord::Active(entry)=>{
                out.push(FlatNvar{entry:entry.clone(),depth:scope_depth,parent});
                let nested_end=entry.data_offset.saturating_add(entry.data_length);
                match nvar_record(image,entry.data_offset,nested_end,used){
                    NvarRecord::Active(nested)=>if scope_depth<max_depth{collect_nvar(image,nested,nested_end,scope_depth+1,Some(entry.offset),max_depth,used,out,limitations,partial);}else{nvar_omission(limitations,partial,format!("Nested NVAR chain below max_depth {max_depth} under variable at 0x{:x}.",entry.offset));},
                    NvarRecord::Limited=>{nvar_omission(limitations,partial,format!("Structural record limit {NVAR_RECORD_LIMIT} reached at nested NVAR candidate 0x{:x}.",entry.data_offset));return entry.end;},
                    NvarRecord::Invalid|NvarRecord::Malformed(_) if image.get(entry.data_offset..entry.data_offset.saturating_add(4).min(nested_end))==Some(b"NVAR")=>nvar_omission(limitations,partial,format!("Possible nested NVAR record at 0x{:x} has an incomplete or invalid extent.",entry.data_offset)),
                    _=>(),
                }
                cursor=entry.end;current=nvar_search_successor(image,cursor,frame_end,used);
            }
        }
    }
}

fn inspect_uefi_nvram(args: &Json) -> Result<Json, String> {
    strict_keys(args, &["path", "max_stores", "max_depth"])?;
    let path = required_text(args, "path")?;
    let max_stores = optional_u64(args, "max_stores", 64, 1, 1024)? as usize;
    let max_depth = optional_u64(args, "max_depth", 2, 1, 4)? as usize;
    let image = read_bounded(&path, UEFI_MAX_BYTES)?;
    let digest = sha256_hex(&image);
    let mut stores = Vec::new(); let mut limitations = Vec::new(); let mut partial = false; let mut used=0usize; let mut cursor=0usize;
    while cursor + 11 <= image.len() {
        let Some(relative) = image[cursor..].windows(4).position(|w| w == b"NVAR") else { break };
        let at = cursor + relative;
        match nvar_record(&image, at, image.len(), &mut used) {
            NvarRecord::Active(first) => {
                if stores.len() >= max_stores { limitations.push(format!("Stopped after {max_stores} NVRAM stores; additional stores exist.")); partial=true; break; }
                let mut variables=Vec::new();
                let end=collect_nvar(&image,first.clone(),image.len(),0,None,max_depth,&mut used,&mut variables,&mut limitations,&mut partial);
                let mut padding=0usize; while end.saturating_add(padding)<image.len() && image[end+padding]==0xff { padding+=1; }
                if !variables.is_empty() {
                    let vars=variables.into_iter().map(|v| {
                        let data_end=v.entry.data_offset+v.entry.data_length;
                        jobj(vec![
                            ("offset",jnum(v.entry.offset as u64)),("name",v.entry.name.map(jstr).unwrap_or(Null)),("attributes",jnum(v.entry.attributes as u64)),
                            ("next",jnum(v.entry.next as u64)),("guid_index",v.entry.guid_index.map(|x|jnum(x as u64)).unwrap_or(Null)),("guid",v.entry.guid.map(jstr).unwrap_or(Null)),
                            ("depth",jnum(v.depth as u64)),("parent_offset",v.parent.map(|x|jnum(x as u64)).unwrap_or(Null)),
                            ("data_offset",jnum(v.entry.data_offset as u64)),("data_length",jnum(v.entry.data_length as u64)),("data_sha256",jstr(sha256_hex(&image[v.entry.data_offset..data_end]))),
                        ])
                    }).collect();
                    stores.push(jobj(vec![("offset",jnum(at as u64)),("name",first.name.map(jstr).unwrap_or(Null)),("variables",Arr(vars)),("trailing_padding",if padding>0 {jnum(padding as u64)} else {Null})]));
                }
                cursor=end.max(at+1);
            }
            NvarRecord::Limited => { limitations.push(format!("Structural record limit {NVAR_RECORD_LIMIT} reached at NVAR candidate 0x{at:x}.")); partial=true; break; }
            _ => cursor=at+1,
        }
    }
    if stores.is_empty() { limitations.push("No AMI NVRAM variable stores (NVAR chains) were found in the image.".into()); }
    let mut evidence_limitations=limitations.clone();
    evidence_limitations.push("Static AMI NVRAM parsing only; variable bytes are reported, never interpreted or executed.".into());
    let result=jobj(vec![
        ("parser",jobj(vec![("name",jstr("rea-uefi")),("version",jstr("1.0.0"))])),("input_size",jnum(image.len() as u64)),("image_sha256",jstr(&digest)),
        ("stores",Arr(stores)),("coverage",jstr(if partial {"partial"} else {"complete"})),("limitations",Arr(limitations.iter().cloned().map(Str).collect())),
    ]);
    Ok(evidence("inspect_uefi_nvram",&path,&digest,"file",result,args.clone(),evidence_limitations,vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]))
}

#[derive(Clone)]
struct Fv { offset: usize, length: usize, declared: u64, header: usize, fs_guid: Option<String>, attrs: u32, revision: u8, ext: Option<usize>, blocks: Vec<(u32,u32)> }
fn find_firmware_volumes(bytes: &[u8], max_volumes: usize) -> (Vec<Fv>,Vec<Json>,Vec<String>,bool) {
    let mut volumes=Vec::new(); let mut integrity=Vec::new(); let mut limitations=Vec::new(); let mut partial=false; let mut at=0usize;
    while at+44<=bytes.len() {
        let Some(relative)=bytes[at..].windows(4).position(|w|w==b"_FVH") else {break};
        let sig=at+relative; let Some(start)=sig.checked_sub(40) else {at=sig+4;continue};
        if start+56>bytes.len() { at=sig+4; continue; }
        let declared=read_u64(bytes,start+32,true).unwrap_or(0);
        let header=read_u16(bytes,start+48,true).unwrap_or(0) as usize;
        if declared<56 || header<56 || header>declared as usize { at=sig+4; continue; }
        let actual=usize::try_from(declared).unwrap_or(usize::MAX).min(bytes.len()-start);
        let mut blocks=Vec::new(); let mut block_at=start+56;
        while block_at+8<=start+header {
            let count=read_u32(bytes,block_at,true).unwrap_or(0); let size=read_u32(bytes,block_at+4,true).unwrap_or(0);
            block_at+=8;
            if count==0 && size==0 {break;}
            blocks.push((count,size));
        }
        if actual < declared as usize {
            partial=true;
            integrity.push(jobj(vec![("kind",jstr("size-truncation")),("logical_path",jstr(format!("/fv@{start:x}"))),
                ("source_stream",Null),("range",jobj(vec![("offset",jnum(start as u64)),("length",jnum(actual as u64))])),
                ("detail",jstr(format!("Declared firmware volume length {declared} exceeds the remaining {} image bytes.",bytes.len()-start)))]));
        }
        if volumes.len()>=max_volumes {limitations.push(format!("Stopped after {max_volumes} firmware volumes; additional candidates may remain."));partial=true;break;}
        volumes.push(Fv { offset:start,length:actual,declared,header,fs_guid:guid_le(&bytes[start+16..start+32]),attrs:read_u32(bytes,start+44,true).unwrap_or(0),revision:bytes[start+55],ext:read_u16(bytes,start+52,true).filter(|v|*v!=0).map(|v|v as usize),blocks });
        // Keep scanning within a volume as well: firmware volumes can be nested.
        // Advancing past the signature prevents rediscovering this candidate.
        at=sig.saturating_add(4);
    }
    if volumes.is_empty() {limitations.push("No valid firmware volume header was found in the selected image.".into());}
    (volumes,integrity,limitations,partial)
}
fn inspect_uefi_firmware(args: &Json) -> Result<Json, String> {
    uefi::inspect(args)
}
fn unknown_range(bytes: &[u8], offset: usize, length: usize) -> Json {
    let slice=&bytes[offset..offset+length];
    let erasure=if slice.iter().all(|b|*b==0xff){"0xff"}else if slice.iter().all(|b|*b==0){"0x00"}else{"none"};
    let class=if erasure=="0xff"{"erased-ff"}else if erasure=="0x00"{"erased-00"}else{"no-fv-magic"};
    jobj(vec![("source_stream",Null),("offset",jnum(offset as u64)),("length",jnum(length as u64)),("sha256",jstr(sha256_hex(slice))), ("classification",jstr(class)),("erasure",jstr(erasure))])
}

fn extract_uefi_firmware(args: &Json) -> Result<Json, String> {
    uefi::extract(args)
}

#[derive(Clone)]
struct ElfSection { name: String, name_known:bool, kind: u32, flags: u64, address: u64, offset: u64, size: u64, link: u32, info: u32, align: u64, entry_size: u64, header_offset:u64 }
#[derive(Clone)]
struct ElfInfo { class: u8, little: bool, machine: u16, kind: u16, entry: u64, phoff: u64, phentsize: u16, phnum: u16, sections: Vec<ElfSection> }
fn elf_info(bytes: &[u8]) -> Option<ElfInfo> {
    if bytes.len()<52 || bytes.get(..4)?!=b"\x7fELF" { return None; }
    let class=*bytes.get(4)?; let encoding=*bytes.get(5)?;
    if !matches!(class,1|2)||!matches!(encoding,1|2){return None;}
    let le=encoding==1;
    let kind=read_u16(bytes,16,le)?; let machine=read_u16(bytes,18,le)?;
    let (entry,phoff,shoff,ehsize,phentsize,phnum,shentsize,shnum,shstrndx)=if class==2 {
        (read_u64(bytes,24,le)?,read_u64(bytes,32,le)?,read_u64(bytes,40,le)?,read_u16(bytes,52,le)?,read_u16(bytes,54,le)?,read_u16(bytes,56,le)?,read_u16(bytes,58,le)?,read_u16(bytes,60,le)?,read_u16(bytes,62,le)?)
    } else {
        (read_u32(bytes,24,le)? as u64,read_u32(bytes,28,le)? as u64,read_u32(bytes,32,le)? as u64,read_u16(bytes,40,le)?,read_u16(bytes,42,le)?,read_u16(bytes,44,le)?,read_u16(bytes,46,le)?,read_u16(bytes,48,le)?,read_u16(bytes,50,le)?)
    };
    if ehsize as usize>bytes.len(){return None;}
    let width=shentsize as usize;
    if shnum==0 || width==0 || shoff>bytes.len() as u64 { return Some(ElfInfo{class,little:le,machine,kind,entry,phoff,phentsize,phnum,sections:Vec::new()}); }
    let total=(shoff as usize).checked_add(width.checked_mul(shnum as usize)?)?;
    if total>bytes.len() || width < if class==2 {64}else{40} {return None;}
    let mut raw=Vec::new();
    for i in 0..shnum as usize {
        let at=shoff as usize+i*width;
        let name=read_u32(bytes,at,le)?;
        let stype=read_u32(bytes,at+4,le)?;
        let (flags,address,offset,size,link,info,align,entsize)=if class==2 {
            (read_u64(bytes,at+8,le)?,read_u64(bytes,at+16,le)?,read_u64(bytes,at+24,le)?,read_u64(bytes,at+32,le)?,read_u32(bytes,at+40,le)?,read_u32(bytes,at+44,le)?,read_u64(bytes,at+48,le)?,read_u64(bytes,at+56,le)?)
        } else {
            (read_u32(bytes,at+8,le)? as u64,read_u32(bytes,at+12,le)? as u64,read_u32(bytes,at+16,le)? as u64,read_u32(bytes,at+20,le)? as u64,read_u32(bytes,at+24,le)?,read_u32(bytes,at+28,le)?,read_u32(bytes,at+32,le)? as u64,read_u32(bytes,at+36,le)? as u64)
        };
        raw.push((name,ElfSection{name:String::new(),name_known:false,kind:stype,flags,address,offset,size,link,info,align,entry_size:entsize,header_offset:at as u64}));
    }
    if let Some((_,strsec))=raw.get(shstrndx as usize) {
        if strsec.kind==3 && strsec.offset.checked_add(strsec.size).map_or(false,|e|e<=bytes.len() as u64) {
            let table=&bytes[strsec.offset as usize..(strsec.offset+strsec.size) as usize];
            for (name,section) in &mut raw { if let Some(value)=c_string(table,*name as usize){section.name=value;section.name_known=true;} }
        }
    }
    Some(ElfInfo{class,little:le,machine,kind,entry,phoff,phentsize,phnum,sections:raw.into_iter().map(|(_,s)|s).collect()})
}
fn c_string(bytes:&[u8],at:usize)->Option<String>{let tail=bytes.get(at..)?;let end=tail.iter().position(|b|*b==0)?;Some(String::from_utf8_lossy(&tail[..end]).into_owned())}
fn section_data<'a>(bytes:&'a [u8],s:&ElfSection)->Option<&'a [u8]>{if s.kind==8{return None;}let start=usize::try_from(s.offset).ok()?;let end=usize::try_from(s.offset.checked_add(s.size)?).ok()?;bytes.get(start..end)}
fn gpu_cuda_info_records(bytes:&[u8],little:bool)->Result<Vec<(u8,u8,u16,usize,usize)>,String>{
    let mut records=Vec::new();let mut offset=0usize;
    while offset<bytes.len(){
        if records.len()>=262_144{return Err("CUDA metadata exceeds 262144 aggregate record visits".into());}
        let Some(header)=bytes.get(offset..offset.saturating_add(4))else{return Err("CUDA nv.info record header is truncated".into());};
        let format=header[0];let attribute=header[1];let value=read_u16(header,2,little).ok_or("CUDA nv.info value is truncated")?;
        if !(1..=4).contains(&format){return Err("Unknown CUDA nv.info record format".into());}
        let data_length=if format==4{value as usize}else{0};let record_length=4usize.checked_add(data_length).ok_or("CUDA nv.info record extent overflows")?;
        let data_start=offset+4;if data_start.checked_add(data_length).is_none_or(|end|end>bytes.len()){return Err("CUDA nv.info value exceeds its section".into());}
        records.push((format,attribute,value,data_start,data_length));offset=offset.checked_add(record_length).ok_or("CUDA nv.info offset overflows")?;
    }
    Ok(records)
}
fn range_at(offset:u64,size:u64)->Json{jobj(vec![("offset",jnum(offset)),("bytes",jnum(size))])}
fn elf_type_name(kind:u16)->&'static str{match kind{1=>"relocatable",2=>"executable",3=>"shared",4=>"core",_=>"unknown"}}

fn inspect_kernel_build_config(args:&Json)->Result<Json,String>{ kernel_config::inspect(args) }
fn kernel_file_codec(bytes:&[u8])->Option<&'static str>{
    if bytes.starts_with(&[0x1f,0x8b]){Some("gzip")}
    else if bytes.starts_with(&[0xfd,0x37,0x7a,0x58,0x5a,0]){Some("xz")}
    else if bytes.starts_with(&[0x28,0xb5,0x2f,0xfd]){Some("zstd")}
    else if bytes.starts_with(&[0x04,0x22,0x4d,0x18]){Some("lz4")}
    else if bytes.starts_with(b"BZh"){Some("bzip2")}
    else if bytes.starts_with(&[0x89,b'L',b'Z',b'O',0]){Some("lzo")}
    else{None}
}
fn kernel_banner(bytes:&[u8])->Option<(String,String,Option<String>,Option<String>,Json)>{
    let mut search=0usize;
    let mut placeholder:Option<((String,String,Option<String>,Option<String>,Json),String)>=None;
    while search+14<=bytes.len(){
        let Some(relative)=bytes[search..].windows(14).position(|w|w==b"Linux version ")else{break};let at=search+relative;
        let end=bytes[at..].iter().position(|b|*b==b'\n').map(|n|at+n).unwrap_or(bytes.len()).min(at+512);
        if let Ok(text)=std::str::from_utf8(&bytes[at..end]){
            let text=text.trim_end_matches('\r');
            if let Some(rest)=text.strip_prefix("Linux version "){
                let token_end=rest.find(char::is_whitespace).unwrap_or(rest.len());let version=&rest[..token_end];
                if version.as_bytes().first().map_or(false,|b|b.is_ascii_digit())&&version.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'+'|b'_'|b'~'|b'-')){
                    let mut remainder=&rest[token_end..];let mut builder=None;let mut compiler=None;
                    if remainder.starts_with(" (") {if let Some(close)=remainder.find(')'){if close>=2{builder=Some(remainder[2..close].to_string());remainder=&remainder[close+1..];}}}
                    if remainder.starts_with(" (") {let marked=remainder.rfind(") #");if let Some(close)=marked.filter(|n|*n>2){compiler=Some(remainder[2..close].to_string());}else if remainder.ends_with(')')&&remainder.len()>3{compiler=Some(remainder[2..remainder.len()-1].to_string());}}
                    let text_bytes=text.len();let banner=(text.to_string(),version.to_string(),builder,compiler,jobj(vec![("space",jstr("file")),("offset",jnum(at as u64)),("bytes",jnum(text_bytes as u64))]));
                    let placeholder_mark=text.rfind(") #");
                    let placeholder_prefix=placeholder_mark.filter(|mark|text.as_bytes().get(mark+3)==Some(&b' ')||text.ends_with(' ')).map(|mark|text[..mark+3].to_string());
                    match (&placeholder,placeholder_prefix){
                        (None,None)=>return Some(banner),
                        (None,Some(prefix))=>placeholder=Some((banner,prefix)),
                        (Some((_,prefix)),None) if text.starts_with(prefix)=>return Some(banner),
                        _=>(),
                    }
                }
            }
        }
        search=at+1;
    }
    placeholder.map(|(banner,_)|banner)
}

fn inspect_kernel_module(args:&Json)->Result<Json,String>{
    kernel_module::inspect(args)
}
fn inspect_kernel_module_retired(args:&Json)->Result<Json,String>{
    strict_keys(args,&["path","max_file_bytes","max_entries","max_modinfo_key_bytes","max_modinfo_value_bytes"])?;
    let path=required_text(args,"path")?;let max_file=optional_u64(args,"max_file_bytes",64*1024*1024,64,FILE_MAX_BYTES)?;let max_entries=optional_u64(args,"max_entries",8192,1,65536)? as usize;
    let max_key=optional_u64(args,"max_modinfo_key_bytes",256,1,FILE_MAX_BYTES)? as usize;let max_value=optional_u64(args,"max_modinfo_value_bytes",4096,1,FILE_MAX_BYTES)? as usize;
    let bytes=read_bounded(&path,max_file)?;let digest=sha256_hex(&bytes);
    let compression=if bytes.starts_with(&[0x1f,0x8b]){Some("gzip")}else if bytes.starts_with(&[0xfd,0x37,0x7a,0x58,0x5a,0]){Some("xz")}else if bytes.starts_with(&[0x28,0xb5,0x2f,0xfd]){Some("zstd")}else{None};
    let mut decoded=None;let mut compression_failure=None;let mut compression_info=Null;
    if let Some(codec)=compression{
        if codec=="gzip"{
            match kernel_config::decompress_gzip_stream(&bytes,max_file.min(FILE_MAX_BYTES) as usize){
                Ok(raw)=>{compression_info=jobj(vec![("codec",jstr(codec)),("status",jstr("decoded")),("encoded_bytes",jnum(bytes.len() as u64)),("decoded_bytes",jnum(raw.len() as u64)),("decoded_sha256",jstr(sha256_hex(&raw)))]);decoded=Some(raw);}
                Err(error)=>{compression_failure=Some((codec,"malformed",error.clone()));compression_info=jobj(vec![("codec",jstr(codec)),("status",jstr("malformed")),("reason",jstr(error))]);}
            }
        }else{
            let reason=format!("The selected {codec} module container is not decoded by the built-in reader.");
            compression_failure=Some((codec,"unsupported",reason.clone()));compression_info=jobj(vec![("codec",jstr(codec)),("status",jstr("unsupported")),("reason",jstr(reason))]);
        }
    }
    let module_bytes=decoded.as_deref().unwrap_or(&bytes);let elf=elf_info(module_bytes);
    let mut limitations=vec!["Module strings and section names are target-derived and untrusted.".to_string(),
        "The target's module structure and symbol-table entry layouts are kernel-version specific and are not decoded.".into(),
        "Only classic module version records are decoded; extended version tables are not examined.".into(),
        "Signature cryptography can establish integrity, but the target kernel's trust policy is not available to this reader.".into()];
    let (format,byte_order,machine,kind,applicability,compression_json,next_probe,modinfo,versions,this_module,ksymtab,init_text,exit_text,coverage,examined)=if let Some((codec,status,reason))=compression_failure{
        limitations.push(if status=="unsupported"{format!("The {codec} module container was not decompressed.")}else{format!("The {codec} module container could not be decoded: {reason}")});
        (Null,Null,Null,Null,"unsupported",compression_info.clone(),jobj(vec![("operation",jstr("module_container_decode")),("rationale",jstr(reason))]),Null,Null,Null,Null,Null,Null,status,0usize)
    } else if let Some(elf)=elf {
        let tyname=elf_type_name(elf.kind);let applic=if elf.kind==1{"applicable"}else{"not_applicable"};
        if elf.kind!=1 {
            limitations.push(format!("The ELF object type is {tyname}; kernel-module metadata was not inspected."));
            (jstr(if elf.class==2{"elf64"}else{"elf32"}),jstr(if elf.little{"little"}else{"big"}),jnum(elf.machine as u64),jnum(elf.kind as u64),"not_applicable",Null,Null,Null,Null,Null,Null,Null,Null,"not_applicable",0usize)
        } else {
        let sec_by_name=|name:&str|elf.sections.iter().find(|s|s.name==name);
        let mut duplicate_names=BTreeMap::<String,usize>::new();
        for section in &elf.sections{if !section.name.is_empty(){*duplicate_names.entry(section.name.clone()).or_default()+=1;}}
        let duplicates=duplicate_names.into_iter().filter(|(_,count)|*count>1).collect::<Vec<_>>();
        for (name,count) in &duplicates{limitations.push(format!("ELF section name {name:?} occurs {count} times; only the first occurrence was examined."));}
        let mi=sec_by_name(".modinfo");let versions_sec=sec_by_name("__versions").or_else(||sec_by_name(".versions"));
        let mut examined=0usize;
        let modinfo_json=if let Some(sec)=mi {
            let section_compressed=sec.flags&0x800!=0;let section_data_opt=section_data(&bytes,sec);let section_unbacked=section_data_opt.is_none();
            let section_unsupported=section_compressed||section_unbacked;
            let loc=if section_data_opt.is_some(){range_at(sec.offset,sec.size)}else{Null};
            let sha=section_data_opt.map(sha256_hex).map(jstr).unwrap_or(Null);
            let mut rows=Vec::new();let mut key_omitted=false;let mut value_omitted=false;
            if !section_unsupported { if let Some(raw)=section_data(&bytes,sec){
                for (i,field) in raw.split(|b|*b==0).filter(|x|!x.is_empty()).enumerate(){
                    if examined>=max_entries{return Err(format!("Module entry budget {max_entries} was exceeded."));} examined+=1;
                    let field_at=field.as_ptr() as usize-raw.as_ptr() as usize;let terminated=raw.get(field_at+field.len())==Some(&0);let raw_end=(field_at+field.len()+if terminated{1}else{0}).min(raw.len());let raw_entry=&raw[field_at..raw_end];
                    let split=field.iter().position(|b|*b==b'=');let key_bytes=split.map(|n|&field[..n]);let val_bytes=split.map(|n|&field[n+1..]);
                    let reason=if !terminated{Some("unterminated_modinfo_entry")}else if split.is_none(){Some("modinfo_missing_separator")}else if key_bytes==Some(&[][..]){Some("modinfo_empty_key")}else{None};
                    let mut omitted=Vec::new();let key_out=key_bytes.and_then(|s|if s.len()<=max_key{Some(latin1(s))}else{key_omitted=true;omitted.push("key".into());None});
                    let value_out=val_bytes.and_then(|s|if s.len()<=max_value{Some(latin1(s))}else{value_omitted=true;omitted.push("value".into());None});
                    let start=sec.offset as usize+field_at;
                    rows.push(jobj(vec![("index",jnum(i as u64)),("location",range(start,raw_entry.len())),("key",key_out.map(jstr).unwrap_or(Null)),("value",value_out.map(jstr).unwrap_or(Null)),
                        ("raw_sha256",jstr(sha256_hex(raw_entry)),),("raw_hex",if raw_entry.len()<=4096{jstr(hex_bytes(raw_entry))}else{Null}),
                        ("status",jstr(if reason.is_some(){"malformed"}else{"observed"})),("reason",reason.map(jstr).unwrap_or(Null)),("omitted_fields",Arr(omitted.into_iter().map(Str).collect()))]));
                }
            }}
            let mut record=BTreeMap::from([(String::from("status"),jstr(if section_compressed{"unsupported"}else if section_unbacked{"malformed"}else{"present"})),
                (String::from("location"),loc),(String::from("sha256"),sha),(String::from("entries"),Arr(rows)),
                (String::from("reason"),if section_compressed{jstr("modinfo_section_compressed")}else if section_unbacked{jstr("modinfo_section_not_file_backed")}else{Null})]);
            if key_omitted {record.insert("omission_limits".into(),Arr(vec![jobj(vec![("control_kind",jstr("parameter")),("parameter",jstr("max_modinfo_key_bytes")),("effective_value",jnum(max_key as u64)),("unit",jstr("bytes")),("minimum",jnum(1)),("maximum",jnum(FILE_MAX_BYTES)),("default_value",jnum(256)),("applies_at",jstr("next_call"))])]));}
            if value_omitted {let item=jobj(vec![("control_kind",jstr("parameter")),("parameter",jstr("max_modinfo_value_bytes")),("effective_value",jnum(max_value as u64)),("unit",jstr("bytes")),("minimum",jnum(1)),("maximum",jnum(FILE_MAX_BYTES)),("default_value",jnum(4096)),("applies_at",jstr("next_call"))]);
                match record.get_mut("omission_limits"){Some(Arr(v))=>v.push(item),_=>{record.insert("omission_limits".into(),Arr(vec![item]));}}
            }
            Obj(record.into())
        }else{jobj(vec![("status",jstr("absent")),("location",Null),("sha256",Null),("entries",Arr(Vec::new())),("reason",Null)])};
        let ver_json=if let Some(sec)=versions_sec{
            let layout=if elf.class==2{"elf64_unsigned_long_name56"}else{"elf32_unsigned_long_name60"};let width=if elf.class==2{8}else{4};let mut rows=Vec::new();
            let unbacked=section_data(&bytes,sec).is_none();let malformed=section_data(&bytes,sec).map(|raw|raw.len()%64!=0).unwrap_or(false);
            if let Some(raw)=section_data(&bytes,sec){
                if raw.len()%64!=0 { limitations.push("The version section size is not a multiple of 64 bytes.".into()); }
                for (i,row) in raw.chunks_exact(64).enumerate(){if examined>=max_entries{return Err(format!("Module entry budget {max_entries} was exceeded."));}examined+=1;
                    let crc=if width==8{read_u64(row,0,elf.little).unwrap_or(0)}else{read_u32(row,0,elf.little).unwrap_or(0) as u64};
                    let name_bytes=&row[width..];let name_end=name_bytes.iter().position(|b|*b==0);let name=name_end.map(|n|latin1(&name_bytes[..n]));
                    let crc_text=if width==8{format!("{crc:016x}")}else{format!("{crc:08x}")};
                    rows.push(jobj(vec![("index",jnum(i as u64)),("location",range(sec.offset as usize+i*64,64)),("crc_hex",jstr(crc_text)),
                        ("name",name.map(jstr).unwrap_or(Null)),("status",jstr(if name_end.is_some(){"observed"}else{"malformed"})),("reason",if name_end.is_some(){Null}else{jstr("version_name_unterminated")} )]));
                }
            }
            let compressed=sec.flags&0x800!=0;let closed=malformed||compressed||unbacked;
            jobj(vec![("status",jstr(if compressed{"unsupported"}else if unbacked||malformed{"malformed"}else{"present"})),("layout",jstr(layout)),("entry_bytes",jnum(64)),
                ("location",if closed{Null}else{range_at(sec.offset,sec.size)}),("sha256",if closed{Null}else{jstr(section_data(&bytes,sec).map(sha256_hex).unwrap_or_default())}),
                ("entries",if closed{Arr(Vec::new())}else{Arr(rows)}),("reason",if compressed{jstr("versions_section_compressed")}else if unbacked{jstr("versions_section_not_file_backed")}else if malformed{jstr("versions_size_not_multiple")}else{Null})])
        }else{jobj(vec![("status",jstr("absent")),("layout",jstr(if elf.class==2{"elf64_unsigned_long_name56"}else{"elf32_unsigned_long_name60"})),("entry_bytes",jnum(64)),("location",Null),("sha256",Null),("entries",Arr(Vec::new())),("reason",Null)])};
        let this=sec_by_name(".gnu.linkonce.this_module").map(|s|if section_data(&bytes,s).is_some(){jobj(vec![("status",jstr("present")),("location",range_at(s.offset,s.size)),("layout",jstr("unknown"))])}else{jobj(vec![("status",jstr("unsupported")),("location",Null),("layout",jstr("unknown"))])}).unwrap_or_else(||jobj(vec![("status",jstr("absent")),("location",Null),("layout",jstr("unknown"))]));
        let mut ks=Vec::new();for sec in &elf.sections{if (sec.name.starts_with("__ksymtab")||sec.name.starts_with(".ksymtab"))&&section_data(&bytes,sec).is_some(){if examined>=max_entries{return Err(format!("Module entry budget {max_entries} was exceeded."));}examined+=1;let too_long=sec.name.len()>256;ks.push(jobj(vec![("name",if too_long{Null}else{jstr(&sec.name)}),("location",range_at(sec.offset,sec.size)),("compressed",jbool(sec.flags&0x800!=0)),("reason",if too_long{jstr("ksymtab_name_exceeds_limit")}else{Null})]));}}
        let kt=jobj(vec![("status",jstr("observed")),("sections",Arr(ks))]);
        let sized=|name:&str|sec_by_name(name).map(|s|if section_data(&bytes,s).is_none(){jobj(vec![("status",jstr("unknown")),("location",Null),("bytes",Null),("compressed",Null)])}else{jobj(vec![("status",jstr("present")),("location",range_at(s.offset,s.size)),("bytes",jnum(s.size)),("compressed",jbool(s.flags&0x800!=0))])}).unwrap_or_else(||jobj(vec![("status",jstr("absent")),("location",Null),("bytes",Null),("compressed",Null)]));
        let sig=parse_module_signature(module_bytes);
        if sig.get("status").ok().and_then(|x|x.text().ok())==Some("malformed"){limitations.push("The appended module signature framing is malformed.".into());}
        let coverage_status=if !duplicates.is_empty()||limitations.iter().any(|value|value.starts_with("The appended module signature framing is malformed."))||limitations.len()>4{"partial"}else{"complete"};
        (jstr(if elf.class==2{"elf64"}else{"elf32"}),jstr(if elf.little{"little"}else{"big"}),jnum(elf.machine as u64),jnum(elf.kind as u64),applic,compression_info.clone(),Null,modinfo_json,ver_json,this,kt,sized(".init.text"),sized(".exit.text"),coverage_status,examined)
        }
    }else{
        return Err("Selected input is not a supported ELF module or recognized compressed module container".into());
    };
    let type_name=if let Num(raw)=&kind{raw.parse::<u16>().ok().map(|v|jstr(elf_type_name(v))).unwrap_or(Null)}else{Null};
    let result=jobj(vec![("artifact",artifact(&path,&bytes)),("format",format),("byte_order",byte_order),("machine",machine),("type",kind),("type_name",type_name),
        ("applicability",jstr(applicability)),("compression",compression_json),("next_probe",next_probe),("modinfo",modinfo),("versions",versions),("this_module",this_module),("ksymtab",ksymtab),("init_text",init_text),("exit_text",exit_text),
        ("signature",if applicability=="applicable"{parse_module_signature(module_bytes)}else{Null}),("module_location_scope",jstr(if decoded.is_some(){"decompressed-module"}else{"artifact-file"})),("coverage",jobj(vec![("status",jstr(coverage)),("examined_entries",jnum(examined as u64))])),("limitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let format_name=if elf_info(module_bytes).is_some(){"elf"}else{"file"};
    Ok(evidence("inspect_kernel_module",&path,&digest,format_name,result,args.clone(),limitations,vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]))
}
#[cfg(windows)]
fn verify_module_pkcs7(content:&[u8],signature:&[u8])->Result<(),u32>{
    use std::ffi::c_void;
    #[repr(C)]
    struct VerifyMessagePara{cb_size:u32,encoding_type:u32,crypt_provider:usize,get_signer_certificate:Option<unsafe extern "system" fn(*mut c_void,*mut c_void,*mut c_void)->*mut c_void>,get_arg:*mut c_void}
    #[link(name="crypt32")]
    unsafe extern "system"{
        fn CryptVerifyDetachedMessageSignature(para:*const VerifyMessagePara,signer_index:u32,signature:*const u8,signature_bytes:u32,content_count:u32,content_parts:*const *const u8,content_sizes:*const u32,signer_certificate:*mut *const c_void)->i32;
        fn CertFreeCertificateContext(certificate:*const c_void)->i32;
    }
    if signature.len()>u32::MAX as usize||content.len()>u32::MAX as usize{return Err(87);}
    let para=VerifyMessagePara{cb_size:std::mem::size_of::<VerifyMessagePara>() as u32,encoding_type:0x0001_0001,crypt_provider:0,get_signer_certificate:None,get_arg:std::ptr::null_mut()};
    let content_parts=[content.as_ptr()];let content_sizes=[content.len() as u32];let mut certificate=std::ptr::null();
    let verified=unsafe{CryptVerifyDetachedMessageSignature(&para,0,signature.as_ptr(),signature.len() as u32,1,content_parts.as_ptr(),content_sizes.as_ptr(),&mut certificate)};
    if !certificate.is_null(){unsafe{CertFreeCertificateContext(certificate);}}
    if verified!=0{Ok(())}else{Err(unsafe{GetLastError()})}
}

#[cfg(windows)]
#[link(name="kernel32")]
unsafe extern "system"{fn GetLastError()->u32;}

#[cfg(not(windows))]
fn verify_module_pkcs7(_content:&[u8],_signature:&[u8])->Result<(),u32>{Err(0)}

fn module_signature_verification(content:&[u8],signature:&[u8])->Json{
    match verify_module_pkcs7(content,signature){
        Ok(())=>jobj(vec![("status",jstr("verified")),("scope",jstr("detached-signature-integrity-only")),("trust",jstr("not-evaluated")),("provider",jstr(if cfg!(windows){"windows-crypt32"}else{"unavailable"})),("reason",Null)]),
        Err(code)=>jobj(vec![("status",jstr(if cfg!(windows){"rejected"}else{"unavailable"})),("scope",jstr("detached-signature-integrity-only")),("trust",jstr("not-evaluated")),("provider",jstr(if cfg!(windows){"windows-crypt32"}else{"unavailable"})),("reason",if cfg!(windows){jstr(format!("crypt32 rejected the detached signature (Win32 error {code})"))}else{jstr("Detached signature verification requires the Windows Crypt32 provider.")} )]),
    }
}

fn parse_module_signature(bytes:&[u8])->Json{
    const MAGIC:&[u8]=b"~Module signature appended~\n";
    if !bytes.ends_with(MAGIC){return jobj(vec![("status",jstr("absent")),("magic",Null),("info",Null),("pkcs7",Null),("verification",Null),("reason",Null)]);}
    let magic_at=bytes.len()-MAGIC.len();
    let magic=jobj(vec![("offset",jnum(magic_at as u64)),("bytes",jnum(MAGIC.len() as u64))]);
    let info_len=kernel_module::SIGNATURE_INFO_BYTES;
    if magic_at<info_len{return jobj(vec![("status",jstr("malformed")),("magic",magic),("info",Null),("pkcs7",Null),("verification",Null),("reason",jstr("signature_trailer_truncated"))]);}
    let info_at=magic_at-info_len;let info=&bytes[info_at..magic_at];let sig_len=u32::from_be_bytes(info[8..info_len].try_into().unwrap()) as usize;
    let meta=jobj(vec![("location",range(info_at,info_len)),("algo",jnum(info[0] as u64)),("hash",jnum(info[1] as u64)),("id_type",jnum(info[2] as u64)),("signer_len",jnum(info[3] as u64)),("key_id_len",jnum(info[4] as u64)),
        ("pad",Arr(info[5..8].iter().map(|b|jnum(*b as u64)).collect())),("sig_len",jnum(sig_len as u64))]);
    if sig_len>=info_at||(info[2]==2&&sig_len==0){return jobj(vec![("status",jstr("malformed")),("magic",magic),("info",meta),("pkcs7",Null),("verification",Null),("reason",jstr("signature_length_inconsistent"))]);}
    let sig_at=info_at-sig_len;
    let pkcs=jobj(vec![("location",range(sig_at,sig_len)),("sha256",jstr(sha256_hex(&bytes[sig_at..info_at])))]);
    if info[2]!=2{return jobj(vec![("status",jstr("unsupported")),("magic",magic),("info",meta),("pkcs7",Null),("verification",Null),("reason",jstr("signature_id_type_not_pkcs7"))]);}
    if info[0]!=0||info[1]!=0||info[3]!=0||info[4]!=0||info[5..8].iter().any(|b|*b!=0){return jobj(vec![("status",jstr("malformed")),("magic",magic),("info",meta),("pkcs7",Null),("verification",Null),("reason",jstr("signature_parameters_nonzero"))]);}
    let verification=module_signature_verification(&bytes[..sig_at],&bytes[sig_at..info_at]);
    jobj(vec![("status",jstr("present")),("magic",magic),("info",meta),("pkcs7",pkcs),("verification",verification),("reason",Null)])
}

fn inspect_elf_unwind_ranges(args:&Json)->Result<Json,String>{
    unwind::inspect(args)
}
fn pointer_encoding_name(raw:u8)->String{
    if raw==0xff{return "omit".into();}
    let fmt=match raw&0x0f{0=>"absptr".into(),1=>"uleb128".into(),2=>"udata2".into(),3=>"udata4".into(),4=>"udata8".into(),9=>"sleb128".into(),10=>"sdata2".into(),11=>"sdata4".into(),12=>"sdata8".into(),v=>format!("unknown{v:x}")};
    let app=match raw&0x70{0=>"".into(),0x10=>"pcrel".into(),0x20=>"textrel".into(),0x30=>"datarel".into(),0x40=>"funcrel".into(),0x50=>"aligned".into(),v=>format!("unknown{v:x}")};
    let mut parts=Vec::new();if !app.is_empty(){parts.push(app);}parts.push(fmt);if raw&0x80!=0{parts.push("indirect".into());}parts.join("|")
}

#[derive(Clone)]
struct MftAttrListRef { attribute_type:u32, attribute_id:u16, file_reference:u64 }
#[derive(Clone)]
struct MftFacts { record_bytes:usize, record_count:usize, in_use:usize, directories:usize, extensions:usize, mismatch:usize, unverified:usize, inconsistent:usize, tail:usize, headers:Vec<Json>, omitted:usize, sequences:Vec<Option<u16>>, file_names:Vec<Vec<Json>>, file_name_count:usize, file_name_incomplete:usize, attribute_incomplete:usize, attribute_list_entries:usize, correlated_file_name_extensions:usize, unresolved_file_name_attribute_entries:usize, nonresident_attribute_lists:usize }

fn mft_reference(raw:u64)->Json{
    jobj(vec![("recordNumber",jnum(raw&0x0000_ffff_ffff_ffff)),("sequenceNumber",jnum(raw>>48))])
}
fn parse_mft_names(record:&[u8],base_offset:usize)->(Vec<Json>,bool,bool,bool,Vec<MftAttrListRef>,bool){
    let first=read_u16(record,0x14,true).unwrap_or(0) as usize;
    let declared=read_u32(record,0x18,true).unwrap_or(0) as usize;
    let end=declared.min(record.len());
    let mut cursor=first;let mut names=Vec::new();let mut terminated=false;let mut malformed=first<0x2a||first>end;
    let mut has_list=false;let mut list_entries=Vec::new();let mut nonresident_list=false;
    while !malformed&&cursor+4<=end{
        let kind=read_u32(record,cursor,true).unwrap_or(u32::MAX);
        if kind==u32::MAX{terminated=true;break;}
        if cursor+16>end{malformed=true;break;}
        let length=read_u32(record,cursor+4,true).unwrap_or(0) as usize;
        let form=record[cursor+8];
        if length<16||cursor.checked_add(length).map_or(true,|e|e>end)||form>1{malformed=true;break;}
        if kind==0x20{
            has_list=true;
            if form==1{nonresident_list=true;}
            else if length<24{malformed=true;break;}
            else{
                let value_len=read_u32(record,cursor+16,true).unwrap_or(0) as usize;let value_off=read_u16(record,cursor+20,true).unwrap_or(0) as usize;
                if value_off<24||value_off.checked_add(value_len).map_or(true,|e|e>length){malformed=true;break;}
                let value_start=cursor+value_off;let value_end=value_start+value_len;let mut at=value_start;
                while at<value_end{
                    if value_end-at<26{malformed=true;break;}
                    let entry_type=read_u32(record,at,true).unwrap_or(u32::MAX);let entry_len=read_u16(record,at+4,true).unwrap_or(0) as usize;
                    let name_len=record[at+6] as usize;let name_off=record[at+7] as usize;
                    if entry_len<26||at.checked_add(entry_len).map_or(true,|e|e>value_end){malformed=true;break;}
                    if name_len>0{
                        let name_bytes=name_len.checked_mul(2).and_then(|n|name_off.checked_add(n));
                        if name_off<26||name_bytes.map_or(true,|e|e>entry_len){malformed=true;break;}
                        let raw=&record[at+name_off..at+name_bytes.unwrap()];
                        let units=raw.chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect::<Vec<_>>();
                        if String::from_utf16(&units).is_err(){malformed=true;break;}
                    }
                    list_entries.push(MftAttrListRef{attribute_type:entry_type,attribute_id:read_u16(record,at+24,true).unwrap_or(0),file_reference:read_u64(record,at+16,true).unwrap_or(0)});
                    at+=entry_len;
                }
                if malformed{break;}
            }
        }
        if kind==0x30{
            if form!=0||length<24{malformed=true;break;}
            let value_len=read_u32(record,cursor+16,true).unwrap_or(0) as usize;
            let value_off=read_u16(record,cursor+20,true).unwrap_or(0) as usize;
            if value_off<24||value_off.checked_add(value_len).map_or(true,|e|e>length)||value_len<66{malformed=true;break;}
            let value=cursor+value_off;let char_count=record[value+64] as usize;let namespace=record[value+65];
            let name_end=value+66+char_count.saturating_mul(2);
            if namespace>3||name_end>cursor+value_off+value_len{malformed=true;break;}
            let units=record[value+66..name_end].chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect::<Vec<_>>();
            let Some(name)=String::from_utf16(&units).ok() else{malformed=true;break};
            let parent=read_u64(record,value,true).unwrap_or(0);
            names.push(jobj(vec![("fileOffset",jnum((base_offset+value) as u64)),("attributeId",jnum(read_u16(record,cursor+14,true).unwrap_or(0) as u64)),("parent",mft_reference(parent)),
                ("createdFileTime",jstr(read_u64(record,value+8,true).unwrap_or(0).to_string())),
                ("modifiedFileTime",jstr(read_u64(record,value+16,true).unwrap_or(0).to_string())),
                ("mftChangedFileTime",jstr(read_u64(record,value+24,true).unwrap_or(0).to_string())),
                ("accessedFileTime",jstr(read_u64(record,value+32,true).unwrap_or(0).to_string())),
                ("namespace",jnum(namespace as u64)),("name",jstr(name)),
                ("allocatedBytes",jstr(read_u64(record,value+40,true).unwrap_or(0).to_string())),
                ("dataBytes",jstr(read_u64(record,value+48,true).unwrap_or(0).to_string())),
                ("fileAttributes",jnum(read_u32(record,value+56,true).unwrap_or(0) as u64)),
                ("reparseOrEa",jnum(read_u32(record,value+60,true).unwrap_or(0) as u64))]));
        }
        cursor+=length;
    }
    (names,terminated,malformed,has_list,list_entries,nonresident_list)
}
fn inspect_mft(bytes:&[u8], detail_limit:usize, detail_start:usize)->Result<MftFacts,String>{
    if bytes.len()<48||bytes.get(..4)!=Some(b"FILE"){return Err("The selected MFT acquisition does not begin with a FILE record".into());}
    let record_bytes=read_u32(bytes,0,true).map(|_|read_u32(bytes,0x1c,true).unwrap_or(0) as usize).unwrap_or(0);
    if record_bytes<48||record_bytes>1024*1024{return Err("The MFT first record declares an invalid record size".into());}
    let count=bytes.len()/record_bytes;let tail=bytes.len()%record_bytes;let mut in_use=0;let mut directories=0;let mut extensions=0;let mut mismatch=0;let mut unverified=0;let mut inconsistent=0usize;let mut headers=Vec::new();
    let mut sequences=vec![None;count];let mut file_names=vec![Vec::new();count];let mut attribute_lists=vec![Vec::<MftAttrListRef>::new();count];
    let mut base_references=vec![0u64;count];let mut in_use_slots=vec![false;count];let mut file_name_incomplete_slots=vec![false;count];let mut attribute_incomplete_slots=vec![false;count];
    let mut file_name_count=0usize;let mut nonresident_attribute_lists=0usize;
    let end_index=detail_start.saturating_add(detail_limit).min(count);
    for index in 0..count{
        let at=index*record_bytes;let record=&bytes[at..at+record_bytes];if record.get(..4)!=Some(b"FILE"){continue;}
        let seq_value=read_u16(record,0x10,true).unwrap_or(0);sequences[index]=Some(seq_value);let seq=seq_value as u64;let links=read_u16(record,0x12,true).unwrap_or(0) as u64;let first_attr=read_u16(record,0x14,true).unwrap_or(0) as u64;
        let flags=read_u16(record,0x16,true).unwrap_or(0) as u64;let used=read_u32(record,0x18,true).unwrap_or(0) as u64;let total=read_u32(record,0x1c,true).unwrap_or(0) as u64;
        let base=read_u64(record,0x20,true).unwrap_or(0);let lsn=read_u64(record,0x08,true).unwrap_or(0);let next_attr=read_u16(record,0x28,true).unwrap_or(0) as u64;
        let inuse=flags&1!=0;let directory=flags&2!=0;in_use_slots[index]=inuse;base_references[index]=base;if inuse{in_use+=1;}if inuse&&directory{directories+=1;}if base!=0{extensions+=1;}
        let usa_offset=read_u16(record,4,true).unwrap_or(0) as usize;let usa_count=read_u16(record,6,true).unwrap_or(0) as usize;let sectors=record_bytes/512;let mut verified=0usize;let mut bad=None;let mut malformed=false;
        let layout_ok=record_bytes%512==0&&usa_count==sectors+1&&usa_offset.checked_add(usa_count.saturating_mul(2)).is_some_and(|end|end<=record.len());
        if !layout_ok{malformed=true;unverified+=1;}else{
            if usa_offset>=48&&read_u32(record,44,true).is_some_and(|number|number as usize!=index){inconsistent+=1;}
            let marker=read_u16(record,usa_offset,true).unwrap_or(0);
            if marker==0||marker==0xffff{malformed=true;unverified+=1;}else{
                for sector in 0..sectors{let check=(sector+1)*512-2;if check+2>record.len(){malformed=true;continue;}if read_u16(record,check,true)==Some(marker){verified+=1;}else{bad=Some(sector as u64);}}
                if bad.is_some(){mismatch+=1;}if verified<sectors&&bad.is_none(){unverified+=1;}
            }
        }
        let mut normalized=record.to_vec();
        if !malformed&&bad.is_none()&&verified==sectors{
            for sector in 0..sectors{
                let replacement=read_u16(record,usa_offset+2+(sector*2),true).unwrap_or(0).to_le_bytes();
                let trailer=(sector+1)*512-2;normalized[trailer..trailer+2].copy_from_slice(&replacement);
            }
        }
        let can_read_attrs=!malformed&&bad.is_none()&&verified==sectors;
        let (names,terminated,attr_malformed,_has_list,list_entries,nonresident_list)=if can_read_attrs{parse_mft_names(&normalized,at)}else{(Vec::new(),false,true,false,Vec::new(),false)};
        file_name_count=file_name_count.saturating_add(names.len());
        file_name_incomplete_slots[index]=!can_read_attrs||attr_malformed||nonresident_list;
        attribute_incomplete_slots[index]=!can_read_attrs||attr_malformed||!terminated;
        if nonresident_list{nonresident_attribute_lists+=1;}
        attribute_lists[index]=list_entries;
        file_names[index]=names.clone();
        if detail_limit>0&&index>=detail_start&&index<end_index{
            let mut flag_names=Vec::new();if flags&1!=0{flag_names.push(jstr("in-use"));}if flags&2!=0{flag_names.push(jstr("directory"));}
            let total_bytes=total.min(record_bytes as u64);let used_bytes=used.min(total_bytes);
            headers.push(jobj(vec![("index",jnum(index as u64)),("fileOffset",jnum(at as u64)),("sequenceNumber",jnum(seq)),("hardLinkCount",jnum(links)),
                ("flags",jobj(vec![("raw",jnum(flags)),("names",Arr(flag_names)),("unknownMask",jnum(flags&!3))])),("inUse",jbool(inuse)),("directory",jbool(directory)),
                ("usedBytes",jnum(used_bytes)),("totalBytes",jnum(total_bytes)),("extentValid",jbool(total==record_bytes as u64&&used<=total)),("baseRecordReference",if base==0{Null}else{mft_reference(base)}),
                ("declaredRecordNumber",read_u32(record,0x2c,true).map(|v|jnum(v as u64)).unwrap_or(Null)),("recordNumberMatchesSlot",read_u32(record,0x2c,true).map(|v|jbool(v as usize==index)).unwrap_or(Null)),("logFileSequenceNumber",jstr(lsn.to_string())),("firstAttributeOffset",jnum(first_attr)),("nextAttributeId",jnum(next_attr)),
                ("attributeCoverage",jstr(if can_read_attrs&&!attr_malformed&&terminated{"complete"}else{"incomplete"})),("attributeIssue",if can_read_attrs&&attr_malformed{jstr("malformed_attribute_stream")}else if !can_read_attrs{jstr("unverified_fixups")}else{Null}),("fileNameCoverage",jstr(if !file_name_incomplete_slots[index]{"complete"}else{"incomplete"})),("fileNames",Arr(names)),
                ("fixups",jobj(vec![("sequenceNumber",jnum(read_u16(record,usa_offset,true).unwrap_or(0) as u64)),("entries",jnum(usa_count.saturating_sub(1) as u64)),
                    ("verifiedSectors",jnum(verified as u64)),("coveredSectors",jnum((record_bytes/512) as u64)),("mismatchSector",bad.map(jnum).unwrap_or(Null)),("malformed",jbool(malformed))]))]));
        }
    }
    let mut correlated_records=vec![false;count];let mut unresolved_file_name_attribute_entries=0usize;
    for base_index in 0..count{
        if !in_use_slots[base_index]||base_references[base_index]!=0{continue;}
        let refs=attribute_lists[base_index].iter().filter(|entry|entry.attribute_type==0x30).cloned().collect::<Vec<_>>();
        if refs.is_empty(){continue;}
        let mut resolved=Vec::new();let mut unresolved=false;
        for entry in refs{
            let referenced=(entry.file_reference&0x0000_ffff_ffff_ffff) as usize;let sequence=(entry.file_reference>>48) as u16;
            if referenced>=count||sequences[referenced]!=Some(sequence)||!in_use_slots[referenced]{unresolved=true;unresolved_file_name_attribute_entries+=1;continue;}
            if referenced!=base_index{
                let base_ref=base_references[referenced];let expected=base_index as u64|((sequences[base_index].unwrap_or(0) as u64)<<48);
                if base_ref!=expected{unresolved=true;unresolved_file_name_attribute_entries+=1;continue;}
                correlated_records[referenced]=true;
            }
            let matching=file_names[referenced].iter().filter(|row|row.get("attributeId").ok().and_then(|v|match v{Num(raw)=>raw.parse::<u16>().ok(),_=>None})==Some(entry.attribute_id)).cloned().collect::<Vec<_>>();
            if matching.is_empty(){unresolved=true;unresolved_file_name_attribute_entries+=1;}else{resolved.extend(matching);}
        }
        if !resolved.is_empty(){
            let mut seen=std::collections::BTreeSet::new();resolved.retain(|row|{
                let record=row.get("fileOffset").ok().and_then(|v|match v{Num(raw)=>raw.parse::<usize>().ok(),_=>None}).map(|off|off/record_bytes).unwrap_or(base_index);
                let attr=row.get("attributeId").ok().and_then(|v|match v{Num(raw)=>raw.parse::<u16>().ok(),_=>None}).unwrap_or(0);
                seen.insert((record,attr))
            });
            file_names[base_index]=resolved;
        }
        file_name_incomplete_slots[base_index]|=unresolved;
    }
    for index in 0..count{
        if !in_use_slots[index]||base_references[index]==0{continue;}
        let base_index=(base_references[index]&0x0000_ffff_ffff_ffff) as usize;let base_sequence=(base_references[index]>>48) as u16;
        if base_index>=count||sequences[base_index]!=Some(base_sequence)||!in_use_slots[base_index]{file_name_incomplete_slots[index]=true;}
    }
    for row in &mut headers{
        if let Obj(map)=row{
            let index=map.get("index").and_then(|v|match v{Num(raw)=>raw.parse::<usize>().ok(),_=>None});
            if let Some(index)=index.filter(|i|*i<count){
                map.insert("fileNameCoverage".into(),jstr(if file_name_incomplete_slots[index]{"incomplete"}else{"complete"}));
                map.insert("fileNames".into(),Arr(file_names[index].clone()));
            }
        }
    }
    let file_name_incomplete=(0..count).filter(|i|sequences[*i].is_some()&&file_name_incomplete_slots[*i]).count();
    let attribute_incomplete=(0..count).filter(|i|sequences[*i].is_some()&&attribute_incomplete_slots[*i]).count();
    let attribute_list_entries=attribute_lists.iter().map(Vec::len).sum();
    let correlated_file_name_extensions=correlated_records.iter().filter(|v|**v).count();
    Ok(MftFacts{record_bytes,record_count:count,in_use,directories,extensions,mismatch,unverified,inconsistent,tail,headers,omitted:count.saturating_sub(headers_count(detail_limit,detail_start,count)),sequences,file_names,file_name_count,file_name_incomplete,attribute_incomplete,attribute_list_entries,correlated_file_name_extensions,unresolved_file_name_attribute_entries,nonresident_attribute_lists})
}
fn headers_count(limit:usize,start:usize,total:usize)->usize{total.saturating_sub(start).min(limit)}
fn mft_metadata(m:&MftFacts,start:usize,limit:usize)->Json{
    let mut out=BTreeMap::from([(String::from("kind"),jstr("ntfs-mft")),(String::from("record_bytes"),jnum(m.record_bytes as u64)),(String::from("record_count"),jnum(m.record_count as u64)),(String::from("in_use_record_count"),jnum(m.in_use as u64)),
        (String::from("directory_record_count"),jnum(m.directories as u64)),(String::from("extension_record_count"),jnum(m.extensions as u64)),(String::from("fixup_mismatch_count"),jnum(m.mismatch as u64)),
        (String::from("fixup_unverified_record_count"),jnum(m.unverified as u64)),(String::from("truncated_tail_bytes"),jnum(m.tail as u64)),(String::from("record_headers"),Arr(m.headers.clone())),(String::from("omitted_record_headers"),jnum(m.omitted as u64)),
        (String::from("file_name_count"),jnum(m.file_name_count as u64)),(String::from("file_name_incomplete_record_count"),jnum(m.file_name_incomplete as u64)),(String::from("attribute_incomplete_record_count"),jnum(m.attribute_incomplete as u64))]);
    let indexes:Vec<usize>=m.sequences.iter().enumerate().filter_map(|(index,seq)|seq.map(|_|index)).collect();
    let low=indexes.iter().position(|index|*index>=start).unwrap_or(indexes.len());
    let end=low.saturating_add(limit.min(32)).min(indexes.len());
    out.insert("record_header_start_index".into(),jnum(start as u64));
    out.insert("next_record_header_index".into(),indexes.get(end).copied().map(|index|jnum(index as u64)).unwrap_or(Null));
    Obj(out.into())
}
fn ref_match(raw:u64,mft:&MftFacts)->Json{
    let index=(raw&0x0000_ffff_ffff_ffff) as usize;let seq=(raw>>48) as usize;
    if raw==0||index>=mft.record_count{return jobj(vec![("kind",jstr("unresolved"))]);}
    let record_index=read_u16_from_mft(mft,index);
    if record_index==Some(seq as u16){jobj(vec![("kind",jstr("matched")),("record",jobj(vec![("index",jnum(index as u64)),("sequenceNumber",jnum(seq as u64)),("fileOffset",jnum((index*mft.record_bytes) as u64))]))])}
    else{jobj(vec![("kind",jstr("unresolved"))])}
}
fn read_u16_from_mft(mft:&MftFacts,index:usize)->Option<u16>{mft.sequences.get(index).copied().flatten()}
fn ref_match_reason(reference:u64,mft:&MftFacts)->Option<&'static str>{
    if reference==0{return Some("empty_reference");}
    let index=(reference&0x0000_ffff_ffff_ffff) as usize;
    if index>=mft.record_count{return Some("record_out_of_range");}
    match read_u16_from_mft(mft,index){
        None=>Some("record_not_present"),
        Some(sequence)=>if sequence as u64==reference>>48{None}else{Some("sequence_mismatch")},
    }
}
fn ref_match_128(raw:u128,mft:&MftFacts)->Json{
    let reference=raw as u64;let identifier=(raw>>64) as u64;
    let mut fields:Vec<(&str,Json)>=Vec::new();
    if let Obj(map)=ref_match(reference,mft){
        if let Some(kind)=map.get("kind"){fields.push(("kind",kind.clone()));}
        if let Some(record)=map.get("record"){fields.push(("record",record.clone()));}
    }
    if let Some(reason)=ref_match_reason(reference,mft){fields.push(("reason",jstr(reason)));}
    fields.push(("mftReference",jstr(reference.to_string())));
    fields.push(("fileIdentifier",jstr(identifier.to_string())));
    jobj(fields)
}
fn read_u128(bytes:&[u8],at:usize,le:bool)->Option<u128>{let raw:[u8;16]=bytes.get(at..at.checked_add(16)?)?.try_into().ok()?;Some(if le{u128::from_le_bytes(raw)}else{u128::from_be_bytes(raw)})}

fn inspect_ntfs_journal(args:&Json)->Result<Json,String>{
    strict_keys(args,&["mft_path","journal_path","start_file_offset","max_rows","mft_record_limit","mft_record_start"])?;
    let mft_path=required_text(args,"mft_path")?;let journal_path=required_text(args,"journal_path")?;
    let start=optional_u64(args,"start_file_offset",0,0,9_007_199_254_740_991)? as usize;let max_rows=optional_u64(args,"max_rows",50,1,200)? as usize;
    let mft_limit=optional_u64(args,"mft_record_limit",0,0,32)? as usize;let mft_start=optional_u64(args,"mft_record_start",0,0,9_007_199_254_740_991)? as usize;
    let mft_bytes=read_bounded(&mft_path,64*1024*1024)?;let journal=read_bounded(&journal_path,64*1024*1024)?;
    let mft=inspect_mft(&mft_bytes,mft_limit,mft_start)?;let mft_digest=sha256_hex(&mft_bytes);let journal_digest=sha256_hex(&journal);
    let mut rows=Vec::new();let mut cursor=start;
    if start>journal.len(){return Err("start_file_offset exceeds the journal acquisition".into());}
    while cursor<journal.len()&&rows.len()<max_rows{
        let remaining=&journal[cursor..];
        if remaining.len()>=8&&remaining[..8].iter().all(|b|*b==0){
            let start=cursor;cursor+=8;
            while cursor+8<=journal.len()&&journal[cursor..cursor+8].iter().all(|b|*b==0){cursor+=8;}
            rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("padding")),("fileOffset",jnum(start as u64)),("bytes",jnum((cursor-start) as u64))]))]));continue;
        }
        if remaining.len()<8{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("truncated")),("fileOffset",jnum(cursor as u64))]))]));cursor=journal.len();break;}
        let length=read_u32(remaining,0,true).unwrap_or(0) as usize;let major=read_u16(remaining,4,true).unwrap_or(0);let minor=read_u16(remaining,6,true).unwrap_or(0);
        if length<8||length%8!=0{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor=journal.len();break;}
        if length>remaining.len(){rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("truncated")),("fileOffset",jnum(cursor as u64))]))]));cursor=journal.len();break;}
        if !matches!(major,2|3|4)||minor!=0{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("unsupported")),("fileOffset",jnum(cursor as u64)),("major",jnum(major as u64)),("minor",jnum(minor as u64))]))]));cursor+=length;continue;}
        if major==2{
            if length<60{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor+=length;continue;}
            let data=&remaining[..length];let name_len=read_u16(data,56,true).unwrap_or(0) as usize;let name_offset=read_u16(data,58,true).unwrap_or(0) as usize;
            let name_end=name_offset.checked_add(name_len);let name_valid=name_len%2==0&&name_offset%2==0&&name_offset>=60&&name_end.is_some_and(|end|end<=length);
            if !name_valid{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor+=length;continue;}
            let name_end=name_end.unwrap();let units:Vec<u16>=data[name_offset..name_end].chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect();let name=String::from_utf16_lossy(&units);
            let file_ref=read_u64(data,8,true).unwrap_or(0);let parent=read_u64(data,16,true).unwrap_or(0);let usn=read_u64(data,24,true).unwrap_or(0) as i64;let ts=read_u64(data,32,true).unwrap_or(0);
            let event=jobj(vec![("majorVersion",jnum(2)),("referenceBytes",jnum(8)),("fileOffset",jnum(cursor as u64)),("recordBytes",jnum(length as u64)),("fileReference",jstr(file_ref.to_string())),("parentReference",jstr(parent.to_string())),("usn",jstr(usn.to_string())),
                ("timestampFileTime",if ts==0{Null}else{jstr(ts.to_string())}),("reasonFlags",jnum(read_u32(data,40,true).unwrap_or(0) as u64)),("sourceFlags",jnum(read_u32(data,44,true).unwrap_or(0) as u64)),
                ("securityId",read_u32(data,48,true).map(|v|jnum(v as u64)).unwrap_or(Null)),("fileAttributes",read_u32(data,52,true).map(|v|jnum(v as u64)).unwrap_or(Null)),("name",jstr(name)),
                ("mft",jobj(vec![("file",ref_match(file_ref,&mft)),("parent",ref_match(parent,&mft))]))]);
            rows.push(jobj(vec![("kind",jstr("event")),("event",event)]));cursor+=length;
        }else if major==3{
            if length<76{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor+=length;continue;}
            let data=&remaining[..length];let file_ref=read_u128(data,8,true).unwrap_or(0);let parent=read_u128(data,24,true).unwrap_or(0);let usn=read_u64(data,40,true).unwrap_or(0) as i64;let ts=read_u64(data,48,true).unwrap_or(0);
            let name_len=read_u16(data,72,true).unwrap_or(0) as usize;let name_offset=read_u16(data,74,true).unwrap_or(0) as usize;let name_end=name_offset.checked_add(name_len);
            let name_valid=name_len%2==0&&name_offset%2==0&&name_offset>=76&&name_end.is_some_and(|x|x<=length);
            if !name_valid{rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor+=length;continue;}
            let name_end=name_end.unwrap();let name=String::from_utf16_lossy(&data[name_offset..name_end].chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect::<Vec<_>>());
            let event=jobj(vec![("majorVersion",jnum(3)),("referenceBytes",jnum(16)),("fileOffset",jnum(cursor as u64)),("recordBytes",jnum(length as u64)),("fileReference",jstr(file_ref.to_string())),("parentReference",jstr(parent.to_string())),("usn",jstr(usn.to_string())),
                ("timestampFileTime",if ts==0{Null}else{jstr(ts.to_string())}),("reasonFlags",jnum(read_u32(data,56,true).unwrap_or(0) as u64)),("sourceFlags",jnum(read_u32(data,60,true).unwrap_or(0) as u64)),
                ("securityId",read_u32(data,64,true).map(|v|jnum(v as u64)).unwrap_or(Null)),("fileAttributes",read_u32(data,68,true).map(|v|jnum(v as u64)).unwrap_or(Null)),("name",jstr(name)),
                ("mft",jobj(vec![("file",ref_match_128(file_ref,&mft)),("parent",ref_match_128(parent,&mft))]))]);
            rows.push(jobj(vec![("kind",jstr("event")),("event",event)]));cursor+=length;
        }else if major==4 {
            if length<64 {
                rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor+=length;continue;
            }
            let data=&remaining[..length];let extent_count=read_u16(data,60,true).unwrap_or(0) as usize;
            let extent_size=read_u16(data,62,true).unwrap_or(0) as usize;
            if extent_size<16||extent_size%8!=0||extent_count>(length-64)/extent_size {
                rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("malformed")),("fileOffset",jnum(cursor as u64))]))]));cursor+=length;continue;
            }
            let sample_count=extent_count.min(16);let mut extents=Vec::with_capacity(sample_count);
            for index in 0..sample_count {
                let at=64+index*extent_size;
                extents.push(jobj(vec![("fileOffset",jnum((cursor+at) as u64)),
                    ("offset",jstr((read_u64(data,at,true).unwrap_or(0) as i64).to_string())),
                    ("length",jstr((read_u64(data,at+8,true).unwrap_or(0) as i64).to_string()))]));
            }
            let file_ref=read_u128(data,8,true).unwrap_or(0);let parent=read_u128(data,24,true).unwrap_or(0);
            let event=jobj(vec![("majorVersion",jnum(4)),("referenceBytes",jnum(16)),("fileOffset",jnum(cursor as u64)),
                ("recordBytes",jnum(length as u64)),("fileReference",jstr(file_ref.to_string())),("parentReference",jstr(parent.to_string())),
                ("usn",jstr((read_u64(data,40,true).unwrap_or(0) as i64).to_string())),("timestampFileTime",Null),
                ("reasonFlags",jnum(read_u32(data,48,true).unwrap_or(0) as u64)),("sourceFlags",jnum(read_u32(data,52,true).unwrap_or(0) as u64)),
                ("securityId",Null),("fileAttributes",Null),("name",Null),("remainingExtents",jnum(read_u32(data,56,true).unwrap_or(0) as u64)),
                ("extentCount",jnum(extent_count as u64)),("extentSize",jnum(extent_size as u64)),
                ("omittedExtents",jnum((extent_count-sample_count) as u64)),("extentSample",Arr(extents)),
                ("mft",jobj(vec![("file",ref_match_128(file_ref,&mft)),("parent",ref_match_128(parent,&mft))]))]);
            rows.push(jobj(vec![("kind",jstr("event")),("event",event)]));cursor+=length;
        }else{
            rows.push(jobj(vec![("kind",jstr("coverage")),("issue",jobj(vec![("kind",jstr("unsupported")),("fileOffset",jnum(cursor as u64)),("major",jnum(major as u64)),("minor",jnum(minor as u64))]))]));cursor+=length;
        }
    }
    let next=if cursor<journal.len(){jnum(cursor as u64)}else{Null};
    let mut limitations=Vec::new();
    if mft.inconsistent>0{limitations.push(format!("{} FILE record(s) declare a record number that disagrees with their stream slot",mft.inconsistent));}
    if mft.tail>0{limitations.push(format!("{} trailing byte(s) do not fill a {}-byte record and were not parsed",mft.tail,mft.record_bytes));}
    if mft.mismatch>0{limitations.push(format!("{} record(s) hold a sector trailer that is not the update sequence number; their attributes were not read and no later step should trust them",mft.mismatch));}
    if mft.unverified>0{limitations.push(format!("{} record(s) carry an invalid or incomplete update sequence array; their sector trailers were not fully verified",mft.unverified));}
    if mft.file_name_incomplete>0{limitations.push(format!("Local FILE_NAME coverage is incomplete for {} record(s)",mft.file_name_incomplete));}
    let result=jobj(vec![("mft",jobj(vec![("path",jstr(&mft_path)),("bytes",jnum(mft_bytes.len() as u64)),("sha256",jstr(&mft_digest))])),
        ("journal",jobj(vec![("path",jstr(&journal_path)),("bytes",jnum(journal.len() as u64)),("sha256",jstr(&journal_digest))])),
        ("mftMetadata",mft_metadata(&mft,mft_start,mft_limit)),("rows",Arr(rows)),("historyCompleteness",jstr("unknown")),("nextFileOffset",next),
        ("mftLimitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let params=jobj(vec![
        ("mft_path",jstr(&mft_path)),("journal_path",jstr(&journal_path)),("start_file_offset",jnum(start as u64)),
        ("max_rows",jnum(max_rows as u64)),("mft_record_limit",jnum(mft_limit as u64)),("mft_record_start",jnum(mft_start as u64)),
    ]);
    let mut envelope_limitations=limitations;
    envelope_limitations.push("Journal bytes alone do not establish the acquisition's historical completeness.".into());
    let mut evidence=kernel_module::framed_evidence(
        "inspect_ntfs_journal",&journal_path,&journal_digest,"file",None,
        "rea-ntfs-journal","REA offline NTFS change journal",jstr("1"),"rea.ntfs-journal","derived",
        params,result,envelope_limitations,
        vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&mft_path))]),jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&journal_path))])],
    );
    if let Obj(map)=&mut evidence {
        map.insert("caller_input_paths".into(), jobj(vec![("mft_path", jstr(&mft_path))]));
    }
    Ok(evidence)
}

#[derive(Clone)]
struct PeSection { index:usize, name:String, header_offset:usize, offset:u64, size:u64, flags:u32, file_backed:bool }
fn pe_sections(bytes:&[u8])->Option<Vec<PeSection>>{
    if bytes.get(..2)?!=b"MZ"{return None;}
    let pe=read_u32(bytes,0x3c,true)? as usize;
    if bytes.get(pe..pe.checked_add(4)?)?!=b"PE\0\0"{return None;}
    let coff=pe.checked_add(4)?;let count=read_u16(bytes,coff+2,true)? as usize;let symbol_ptr=read_u32(bytes,coff+8,true)? as usize;
    let symbol_count=read_u32(bytes,coff+12,true)? as usize;let optional=read_u16(bytes,coff+16,true)? as usize;
    let table=coff.checked_add(20)?.checked_add(optional)?;let table_bytes=count.checked_mul(40)?;if table.checked_add(table_bytes)?>bytes.len(){return None;}
    let strings_at=if symbol_ptr>0{symbol_ptr.checked_add(symbol_count.checked_mul(18)?)?}else{usize::MAX};
    let strings=if strings_at.checked_add(4).is_some_and(|end|end<=bytes.len()){
        let len=read_u32(bytes,strings_at,true)? as usize;let end=strings_at.checked_add(len)?;bytes.get(strings_at..end)?
    }else{&[]};
    let mut out=Vec::with_capacity(count);
    for index in 0..count{let at=table+index*40;let field=bytes.get(at..at+8)?;let inline_end=field.iter().position(|b|*b==0).unwrap_or(8);
        let raw=std::str::from_utf8(&field[..inline_end]).ok()?;let name=if let Some(dec)=raw.strip_prefix('/'){
            let offset=dec.parse::<usize>().ok()?;if offset<4||offset>=strings.len(){String::new()}else{let tail=&strings[offset..];let end=tail.iter().position(|b|*b==0).unwrap_or(tail.len());latin1(&tail[..end])}
        }else{raw.trim_end_matches(' ').to_string()};
        let size=read_u32(bytes,at+16,true)? as u64;let offset=read_u32(bytes,at+20,true)? as u64;let flags=read_u32(bytes,at+36,true)?;
        let file_backed=size==0||offset.checked_add(size).is_some_and(|end|end<=bytes.len() as u64);
        out.push(PeSection{index,name,header_offset:at,offset,size,flags,file_backed});
    }
    Some(out)
}
fn is_gpu_section(name:&str)->bool{matches!(name,".nv_fatbin"|".nv_fatb"|".hip_fatbin"|".hip_fat"|".llvm.offloading")}
fn native_gpu_section_object(id:String,name:&str,index:usize,offset:u64,size:u64,header_offset:u64,header_bytes:u64,flags:u32,
    analysis:&str,selected:bool,backed:bool)->Json{
    let location=jobj(vec![("container_id",Null),("offset",jnum(offset)),("size",jnum(size)),("section_index",jnum(index as u64)),("section_name",jstr(name))]);
    let metadata=jobj(vec![("container_id",Null),("offset",jnum(header_offset)),("size",jnum(header_bytes)),("section_index",jnum(index as u64)),("section_name",jstr(name))]);
    let inspection=if analysis=="inventory"{"inventory"}else if !selected{"not-selected"}else if !backed{"malformed"}else{"partial"};
    let mut limits=Vec::new();if analysis=="kernels"&&selected{limits.push(jstr(if backed{"Native GPU container section was inventoried; nested object and kernel records were not decoded."}else{"Native GPU container section is not fully file-backed."}));}
    jobj(vec![("id",jstr(id)),("parent_id",Null),("kind",jstr("native-section")),("target",Null),("payload_target",Null),("cuda_target_header",Null),("amd_target_metadata",Null),
        ("target_consistency",jstr("unknown")),("bundle_id",Null),("compression",jstr("none")),("compression_id",Null),("encoded_size",jnum(size)),("decoded_size",Null),
        ("sha256",Null),("raw_flags",jstr(format!("0x{flags:x}"))),("location",location),("metadata_location",metadata),("inspection",jstr(inspection)),("limitations",Arr(limits))])
}

fn gpu_location(container:Option<&str>,offset:u64,size:u64,section_index:usize,section_name:&str)->Json{
    jobj(vec![("container_id",container.map(jstr).unwrap_or(Null)),("offset",jnum(offset)),("size",jnum(size)),
        ("section_index",jnum(section_index as u64)),("section_name",jstr(section_name))])
}
fn gpu_remap_identity(value:&Json,old:&str,new:&str,parent:&str)->Json{
    match value{
        Obj(fields)=>Obj(fields.iter().map(|(key,value)|{
            let mapped=if key=="parent_id"&&matches!(value,Null){jstr(parent)}else{gpu_remap_identity(value,old,new,parent)};
            (key.clone(),mapped)
        }).collect()),
        Arr(values)=>Arr(values.iter().map(|value|gpu_remap_identity(value,old,new,parent)).collect()),
        Str(text)=>{
            if text==old{jstr(new)}else if text.strip_prefix(old).is_some_and(|tail|tail.starts_with(':')||tail.starts_with('/')){jstr(format!("{new}{}",&text[old.len()..]))}else{Str(text.clone())}
        }
        _=>value.clone(),
    }
}
fn gpu_replace_fields(value:&Json,changes:Vec<(&str,Json)>)->Json{
    let Obj(mut fields)=value.clone() else{return value.clone()};for(key,value)in changes{fields.insert(key.into(),value);}Obj(fields)
}

fn gpu_kernel_row(object_id:&str,id:String,name:String,symbol:Option<String>,representation:&str,location:Json)->Json{
    jobj(vec![("id",jstr(id)),("object_id",jstr(object_id)),("representation",jstr(representation)),("name",jstr(name)),
        ("symbol",symbol.map(jstr).unwrap_or(Null)),("parameter_count",Null),("parameter_bytes",Null),("parameters",Arr(Vec::new())),
        ("registers",jobj(vec![("physical",Null),("sgpr",Null),("vgpr",Null),("agpr",Null),("virtual",Arr(Vec::new()))])),
        ("shared_bytes",Null),("private_bytes",Null),("location",location),
        ("sources",jobj(vec![("parameters",Null),("registers",Null),("shared",Null),("private",Null)])),("limitations",Arr(Vec::new()))])
}

fn msgpack_value(bytes:&[u8],cursor:&mut usize,depth:usize,budget:&mut usize)->Result<Json,String>{
    if depth>32{return Err("AMDGPU metadata nesting exceeds 32 levels".into());}*budget+=1;if *budget>262_144{return Err("AMDGPU metadata exceeds its value budget".into());}
    let code=*bytes.get(*cursor).ok_or("AMDGPU MessagePack token is truncated")?;*cursor+=1;
    let take=|cursor:&mut usize,count:usize|->Result<&[u8],String>{let end=cursor.checked_add(count).ok_or("AMDGPU MessagePack extent overflows")?;let value=bytes.get(*cursor..end).ok_or("AMDGPU MessagePack value is truncated")?;*cursor=end;Ok(value)};
    let string=|cursor:&mut usize,len:usize|->Result<Json,String>{let raw=take(cursor,len)?;let value=std::str::from_utf8(raw).map_err(|_|"AMDGPU metadata contains invalid UTF-8")?;Ok(jstr(value))};
    let array=|cursor:&mut usize,count:usize,budget:&mut usize|->Result<Json,String>{if count>65536{return Err("AMDGPU metadata array exceeds its entry budget".into());}let mut rows=Vec::with_capacity(count.min(4096));for _ in 0..count{rows.push(msgpack_value(bytes,cursor,depth+1,budget)?);}Ok(Arr(rows))};
    let map=|cursor:&mut usize,count:usize,budget:&mut usize|->Result<Json,String>{if count>65536{return Err("AMDGPU metadata map exceeds its entry budget".into());}let mut rows=BTreeMap::new();for _ in 0..count{let key=msgpack_value(bytes,cursor,depth+1,budget)?.text()?.to_string();let value=msgpack_value(bytes,cursor,depth+1,budget)?;if rows.insert(key,value).is_some(){return Err("AMDGPU metadata map has duplicate keys".into());}}Ok(Obj(rows.into()))};
    match code{
        0x00..=0x7f=>Ok(jnum(code as u64)),0xe0..=0xff=>Ok(jint((code as i8) as i64)),0xc0=>Ok(Null),0xc2=>Ok(jbool(false)),0xc3=>Ok(jbool(true)),
        0xa0..=0xbf=>string(cursor,(code&0x1f) as usize),0x90..=0x9f=>array(cursor,(code&0x0f) as usize,budget),0x80..=0x8f=>map(cursor,(code&0x0f) as usize,budget),
        0xd9=>{let len=take(cursor,1)?[0] as usize;string(cursor,len)},0xda=>{let len=u16::from_be_bytes(take(cursor,2)?.try_into().unwrap()) as usize;string(cursor,len)},0xdb=>{let len=u32::from_be_bytes(take(cursor,4)?.try_into().unwrap()) as usize;string(cursor,len)},
        0xdc=>{let count=u16::from_be_bytes(take(cursor,2)?.try_into().unwrap()) as usize;array(cursor,count,budget)},0xdd=>{let count=u32::from_be_bytes(take(cursor,4)?.try_into().unwrap()) as usize;array(cursor,count,budget)},
        0xde=>{let count=u16::from_be_bytes(take(cursor,2)?.try_into().unwrap()) as usize;map(cursor,count,budget)},0xdf=>{let count=u32::from_be_bytes(take(cursor,4)?.try_into().unwrap()) as usize;map(cursor,count,budget)},
        0xcc=>Ok(jnum(take(cursor,1)?[0] as u64)),0xcd=>Ok(jnum(u16::from_be_bytes(take(cursor,2)?.try_into().unwrap()) as u64)),0xce=>Ok(jnum(u32::from_be_bytes(take(cursor,4)?.try_into().unwrap()) as u64)),0xcf=>Ok(jnum(u64::from_be_bytes(take(cursor,8)?.try_into().unwrap()))),
        0xd0=>Ok(jint(take(cursor,1)?[0] as i8 as i64)),0xd1=>Ok(jint(i16::from_be_bytes(take(cursor,2)?.try_into().unwrap()) as i64)),0xd2=>Ok(jint(i32::from_be_bytes(take(cursor,4)?.try_into().unwrap()) as i64)),0xd3=>Ok(jint(i64::from_be_bytes(take(cursor,8)?.try_into().unwrap()))),
        _=>Err(format!("AMDGPU MessagePack token 0x{code:02x} is outside metadata coverage")),
    }
}

fn gpu_u64(value:&Json)->Option<u64>{if let Num(raw)=value{raw.parse().ok()}else{None}}
fn gpu_text<'a>(value:&'a Json,key:&str)->Option<&'a str>{value.get(key).ok().and_then(|v|v.text().ok())}
fn gpu_amd_note_target(value:&str)->Option<&str>{value.rsplit_once("--").map(|(_,target)|target).or_else(||value.rsplit_once("-unknown-").map(|(_,target)|target))}
fn gpu_amd_target_processor(value:&str)->&str{let end=value.find(|ch:char|ch==':'||ch=='+').unwrap_or(value.len());&value[..end]}
fn gpu_amd_processor(flags:u32)->Option<&'static str>{match flags&0xff{
    0x20=>Some("gfx600"),0x21=>Some("gfx601"),0x22=>Some("gfx700"),0x23=>Some("gfx701"),0x24=>Some("gfx702"),0x25=>Some("gfx703"),0x26=>Some("gfx704"),
    0x28=>Some("gfx801"),0x29=>Some("gfx802"),0x2a=>Some("gfx803"),0x2b=>Some("gfx810"),0x2c=>Some("gfx900"),0x2d=>Some("gfx902"),0x2e=>Some("gfx904"),0x2f=>Some("gfx906"),
    0x30=>Some("gfx908"),0x31=>Some("gfx909"),0x32=>Some("gfx90c"),0x33=>Some("gfx1010"),0x34=>Some("gfx1011"),0x35=>Some("gfx1012"),0x36=>Some("gfx1030"),0x37=>Some("gfx1031"),
    0x38=>Some("gfx1032"),0x39=>Some("gfx1033"),0x3a=>Some("gfx602"),0x3b=>Some("gfx705"),0x3c=>Some("gfx805"),0x3d=>Some("gfx1035"),0x3e=>Some("gfx1034"),0x3f=>Some("gfx90a"),
    0x41=>Some("gfx1100"),0x42=>Some("gfx1013"),0x43=>Some("gfx1150"),0x44=>Some("gfx1103"),0x45=>Some("gfx1036"),0x46=>Some("gfx1101"),0x47=>Some("gfx1102"),0x48=>Some("gfx1200"),
    0x49=>Some("gfx1250"),0x4a=>Some("gfx1151"),0x4c=>Some("gfx942"),0x4e=>Some("gfx1201"),0x4f=>Some("gfx950"),0x50=>Some("gfx1310"),0x51=>Some("gfx9-generic"),
    0x52=>Some("gfx10-1-generic"),0x53=>Some("gfx10-3-generic"),0x54=>Some("gfx11-generic"),0x55=>Some("gfx1152"),0x57=>Some("gfx1154"),0x58=>Some("gfx1153"),0x59=>Some("gfx12-generic"),
    0x5a=>Some("gfx1251"),0x5b=>Some("gfx12-5-generic"),0x5c=>Some("gfx1172"),0x5d=>Some("gfx1170"),0x5e=>Some("gfx1171"),0x5f=>Some("gfx9-4-generic"),0x62=>Some("gfx11-7-generic"),
    0x63=>Some("gfx13-generic"),0xeb=>Some("gfx1250-strict"),_=>None}}

fn md5_low64(bytes:&[u8])->u64{
    let shifts:[u32;64]=[7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
    let constants:[u32;64]=[0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391];let mut data=bytes.to_vec();let bit_len=(bytes.len() as u64).wrapping_mul(8);data.push(0x80);while data.len()%64!=56{data.push(0);}data.extend_from_slice(&bit_len.to_le_bytes());
    let(mut a0,mut b0,mut c0,mut d0)=(0x67452301u32,0xefcdab89u32,0x98badcfeu32,0x10325476u32);
    for chunk in data.chunks_exact(64){let mut words=[0u32;16];for(i,word)in words.iter_mut().enumerate(){*word=u32::from_le_bytes(chunk[i*4..i*4+4].try_into().unwrap());}let(mut a,mut b,mut c,mut d)=(a0,b0,c0,d0);
        for i in 0..64{let(f,g)=if i<16{((b&c)|(!b&d),i)}else if i<32{((d&b)|(!d&c),(5*i+1)%16)}else if i<48{(b^c^d,(3*i+5)%16)}else{(c^(b|!d),(7*i)%16)};let next=d;d=c;c=b;b=b.wrapping_add(a.wrapping_add(f).wrapping_add(constants[i]).wrapping_add(words[g]).rotate_left(shifts[i]));a=next;}
        a0=a0.wrapping_add(a);b0=b0.wrapping_add(b);c0=c0.wrapping_add(c);d0=d0.wrapping_add(d);
    }
    u64::from_le_bytes([a0 as u8,(a0>>8) as u8,(a0>>16) as u8,(a0>>24) as u8,b0 as u8,(b0>>8) as u8,(b0>>16) as u8,(b0>>24) as u8])
}

struct CcobDecoded{version:u16,method:u16,width:usize,total:usize,declared:u64,hash:u64,decoded:Vec<u8>,consumed:usize}
fn decode_ccob(bytes:&[u8],maximum:usize)->Result<CcobDecoded,String>{
    if bytes.len()<20||!bytes.starts_with(b"CCOB"){return Err("CCOB header is truncated or has invalid magic".into());}
    let version=read_u16(bytes,4,true).ok_or("CCOB version is truncated")?;let method=read_u16(bytes,6,true).ok_or("CCOB method is truncated")?;
    let(width,total,declared,hash)=match version{1=>(20,bytes.len(),read_u32(bytes,8,true).unwrap_or(0) as u64,read_u64(bytes,12,true).unwrap_or(0)),2=>{let width=24;if bytes.len()<width{return Err("CCOB v2 header is truncated".into());}(width,read_u32(bytes,8,true).unwrap_or(0) as usize,read_u32(bytes,12,true).unwrap_or(0) as u64,read_u64(bytes,16,true).unwrap_or(0))},3=>{let width=32;if bytes.len()<width{return Err("CCOB v3 header is truncated".into());}(width,usize::try_from(read_u64(bytes,8,true).unwrap_or(u64::MAX)).map_err(|_|"CCOB declared extent is too large")?,read_u64(bytes,16,true).unwrap_or(0),read_u64(bytes,24,true).unwrap_or(0))},_=>return Err(format!("Unsupported CCOB version {version}" ) )};
    if total<width||total>bytes.len(){return Err("CCOB declared extent is outside the source range".into());}
    let compressed=&bytes[width..total];let expected=usize::try_from(declared).map_err(|_|"CCOB decoded length exceeds the address space")?;
    let(encoded,consumed)=match method{
        0=>kernel_config::decompress_zlib_prefix(compressed,maximum)?,
        1=>gpu_codec::decode_zstd_prefix(compressed,expected,maximum)?,
        _=>return Err(format!("CCOB compression method {method} is unsupported")),
    };
    if version!=1&&consumed!=total-width{return Err(format!("CCOB {} stream extent disagrees with its declared container length",if method==1{"zstd"}else{"zlib"}));}
    if encoded.len() as u64!=declared{return Err("CCOB decoded length disagrees with its declaration".into());}if md5_low64(&encoded)!=hash{return Err("CCOB truncated MD5 does not match decoded bytes".into());}
    let total=if version==1{width.checked_add(consumed).ok_or("CCOB extent overflows")?}else{total};Ok(CcobDecoded{version,method,width,total,declared,hash,decoded:encoded,consumed})
}

fn gpu_object_row(id:&str,parent:Option<&str>,kind:&str,target:Option<&str>,analysis:&str,selected:bool,encoded:u64,decoded:Option<u64>,location:Json,metadata:Json,sha:Option<&str>,compression:&str,compression_id:Option<String>,raw_flags:Option<String>,mut limitations:Vec<String>)->Json{
    let inspection=if analysis=="inventory"{"inventory"}else if !selected{"not-selected"}else if limitations.is_empty(){"complete"}else{"partial"};
    jobj(vec![("id",jstr(id)),("parent_id",parent.map(jstr).unwrap_or(Null)),("kind",jstr(kind)),("target",target.map(jstr).unwrap_or(Null)),("payload_target",Null),("cuda_target_header",Null),("amd_target_metadata",Null),
        ("target_consistency",jstr("unknown")),("bundle_id",Null),("compression",jstr(compression)),("compression_id",compression_id.map(jstr).unwrap_or(Null)),("encoded_size",jnum(encoded)),("decoded_size",decoded.map(jnum).unwrap_or(Null)),
        ("sha256",sha.map(jstr).unwrap_or(Null)),("raw_flags",raw_flags.map(jstr).unwrap_or(Null)),("location",location),("metadata_location",metadata),("inspection",jstr(inspection)),
        ("limitations",Arr(limitations.drain(..).map(Str).collect()))])
}

fn gpu_scan_decoded_payload(data:&[u8],id:&str,parent:&str,source_offset:u64,analysis:&str,object_ids:&[String],targets:&[String],objects:&mut Vec<Json>,kernels:&mut Vec<Json>,ptx_artifacts:&mut Vec<Json>,limitations:&mut Vec<String>,decode_budget:&mut usize,depth:usize)->bool{
    if depth>8{limitations.push(format!("Nested GPU container depth limit reached below {id}."));return false;}
    if data.len()>*decode_budget{limitations.push(format!("Decoded payload {id} exceeds the remaining GPU work budget."));return false;}*decode_budget=decode_budget.saturating_sub(data.len());
    let selected_object=object_ids.is_empty()||object_ids.iter().any(|value|value==id||value==parent);let selected=selected_object;
    let digest=sha256_hex(data);
    if data.starts_with(b"CCOB"){
        match decode_ccob(data,64*1024*1024){
            Ok(decoded)=>{
                let kind="hip-bundle";let compression=if decoded.method==0{"zlib"}else{"zstd"};let decoded_digest=sha256_hex(&decoded.decoded);let row=gpu_object_row(id,Some(parent),kind,None,analysis,selected,(decoded.total-decoded.width) as u64,Some(decoded.declared),gpu_location(Some(parent),source_offset,decoded.total as u64,0,""),gpu_location(Some(parent),source_offset,decoded.width as u64,0,""),Some(&decoded_digest),compression,Some(format!("ccob:{}:{}",decoded.version,decoded.method)),None,Vec::new());
                objects.push(row);
                let child_id=format!("{id}/decoded");let completed=gpu_scan_decoded_payload(&decoded.decoded,&child_id,id,0,analysis,object_ids,targets,objects,kernels,ptx_artifacts,limitations,decode_budget,depth+1);return completed;
            }
            Err(error)=>{limitations.push(format!("CCOB payload {id}: {error}."));objects.push(gpu_object_row(id,Some(parent),"hip-bundle",None,analysis,selected,data.len().saturating_sub(20) as u64,None,gpu_location(Some(parent),0,data.len() as u64,0,""),gpu_location(Some(parent),0,20,0,""),Some(&digest),"unsupported",Some("ccob:unavailable".into()),None,vec![error]));return false;}
        }
    }
    if data.starts_with(b"\x7fELF"){
        let Some(elf)=elf_info(data)else{limitations.push(format!("ELF payload {id} has a malformed section directory."));return false;};let kind=if elf.machine==190{"cubin"}else if elf.machine==224{"amdgpu"}else{"elf"};
        let (target,cuda_header,amd_metadata,mut found,complete,issues)=if matches!(elf.machine,190|224){gpu_elf_facts(data,id,analysis).unwrap_or((None,Null,Null,Vec::new(),false,vec!["GPU ELF kernel metadata could not be decoded.".into()]))}else{(None,Null,Null,Vec::new(),false,vec!["Nested ELF machine is not a CUDA or AMDGPU code object.".into()])};
        let selected=selected_object&&(targets.is_empty()||target.as_ref().is_some_and(|value|targets.iter().any(|wanted|wanted==value)));
        let mut row=gpu_object_row(id,Some(parent),kind,target.as_deref(),analysis,selected,data.len() as u64,Some(data.len() as u64),gpu_location(Some(parent),source_offset,data.len() as u64,0,""),gpu_location(Some(parent),source_offset,if elf.class==2{64}else{52},0,""),if analysis=="kernels"&&selected{Some(&digest)}else{None},"none",None,None,if analysis=="kernels"&&selected{issues.clone()}else{Vec::new()});
        row=gpu_replace_fields(&row,vec![("cuda_target_header",cuda_header),("amd_target_metadata",amd_metadata)]);objects.push(row);
        if analysis=="kernels"&&selected{kernels.append(&mut found);limitations.extend(issues);return complete;}return true;
    }
    if data.starts_with(b"\x50\xed\x55\xba"){
        return gpu_cuda_fatbinary(data,id,Some(parent),source_offset,0,"",analysis,object_ids,targets,objects,kernels,ptx_artifacts,limitations,decode_budget,depth);
    }
    if let Some(parsed)=ptx::analyze(data,&digest,analysis,&[],&[]){
        let parsed_target=parsed.object.get("target").ok().and_then(|value|value.text().ok());let payload_selected=selected_object&&(targets.is_empty()||parsed_target.is_some_and(|value|targets.iter().any(|wanted|wanted==value)));
        let remapped=gpu_remap_identity(&parsed.object,"file@0",id,parent);let object=gpu_replace_fields(&remapped,vec![("location",gpu_location(Some(parent),source_offset,data.len() as u64,0,"")),("metadata_location",gpu_location(Some(parent),source_offset,0,0,"")),("inspection",jstr(if !payload_selected{"not-selected"}else if parsed.payloads=="complete"{"complete"}else{"partial"}))]);objects.push(object);
        if payload_selected{kernels.extend(parsed.kernels.iter().map(|row|gpu_remap_identity(row,"file@0",id,parent)));ptx_artifacts.extend(parsed.artifacts.iter().map(|row|gpu_remap_identity(row,"file@0",id,parent)));limitations.extend(parsed.limitations);}return analysis!="kernels"||!payload_selected||parsed.payloads=="complete";
    }
    let fake=ElfSection{name:String::from("decoded"),name_known:true,kind:1,flags:0,address:0,offset:0,size:data.len() as u64,link:0,info:0,align:1,entry_size:0,header_offset:0};
    let object_start=objects.len();let kernel_start=kernels.len();let artifact_start=ptx_artifacts.len();
    if let Some((discovery,payloads))=gpu_bundle_section(data,&fake,0,analysis,&[],targets,objects,kernels,ptx_artifacts,limitations,decode_budget){
        let old="file@section-0";for row in objects.iter_mut().skip(object_start){*row=gpu_remap_identity(row,old,id,parent);}for row in kernels.iter_mut().skip(kernel_start){*row=gpu_remap_identity(row,old,id,parent);}for row in ptx_artifacts.iter_mut().skip(artifact_start){*row=gpu_remap_identity(row,old,id,parent);}return discovery&&payloads;
    }
    false
}

fn gpu_cuda_fatbinary(data:&[u8],root_id:&str,parent:Option<&str>,file_offset:u64,section_index:usize,section_name:&str,analysis:&str,object_ids:&[String],targets:&[String],
    objects:&mut Vec<Json>,kernels:&mut Vec<Json>,ptx_artifacts:&mut Vec<Json>,limitations:&mut Vec<String>,decode_budget:&mut usize,depth:usize)->bool{
    let root_selected=object_ids.is_empty()||object_ids.iter().any(|value|value==root_id);let mut root_complete=true;let mut base=0usize;let mut count=0usize;
    while base+16<=data.len()&&count<1024{
        if read_u32(data,base,true)!=Some(0xba55_ed50){let Some(relative)=data[base..].windows(4).position(|window|window==[0x50,0xed,0x55,0xba])else{break};base+=relative;}
        let version=read_u16(data,base+4,true).unwrap_or(0);let header_len=read_u16(data,base+6,true).unwrap_or(0) as usize;let total=usize::try_from(read_u64(data,base+8,true).unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
        if version!=1||header_len<16||base.checked_add(header_len).is_none_or(|end|end>data.len())||total>data.len().saturating_sub(base+header_len){limitations.push("CUDA fatbinary header or extent is malformed.".into());return false;}
        let end=base+header_len+total;let root_loc=gpu_location(parent,file_offset+base as u64,header_len as u64+total as u64,section_index,section_name);
        if count==0{objects.push(gpu_object_row(root_id,parent,"cuda-fatbin",None,analysis,root_selected,(header_len+total) as u64,Some((header_len+total) as u64),root_loc.clone(),gpu_location(parent,file_offset+base as u64,header_len as u64,section_index,section_name),None,"none",None,None,Vec::new()));}
        let mut position=base+header_len;let mut entry_index=0usize;
        while position<end{
            if end-position<64{limitations.push("CUDA entry header is truncated.".into());root_complete=false;break;}
            let kind=read_u16(data,position,true).unwrap_or(0);let entry_version=read_u16(data,position+2,true).unwrap_or(0);let width=read_u32(data,position+4,true).unwrap_or(0) as usize;
            let padded=usize::try_from(read_u64(data,position+8,true).unwrap_or(u64::MAX)).unwrap_or(usize::MAX);let encoded=read_u32(data,position+16,true).unwrap_or(0) as usize;let flags=read_u64(data,position+40,true).unwrap_or(0);let arch=read_u32(data,position+28,true).unwrap_or(0);let declared_decoded=read_u64(data,position+56,true).unwrap_or(0);
            if width<64||width>end-position||padded>end-position-width||encoded>padded{limitations.push("CUDA entry extent is invalid.".into());root_complete=false;break;}
            let compressed=flags&0xb000!=0;let suffix=if flags&0x100000!=0{"a"}else if flags&0x200000!=0{"f"}else{""};let target=Some(format!("sm_{arch}{suffix}"));let compression=if flags&0x8000!=0&&flags&0x2000==0{"zstd"}else if flags&0x2000!=0&&flags&0x8000==0{"lz4"}else if compressed{"unsupported"}else{"none"};
            let child=format!("{root_id}/cuda-entry-{entry_index}");let selected=(object_ids.is_empty()||object_ids.iter().any(|value|value==&child||value==root_id))&&(targets.is_empty()||targets.iter().any(|value|Some(value.as_str())==target.as_deref()));let payload_start=position+width;let payload_size=if compressed{encoded}else{padded};let payload=data.get(payload_start..payload_start+payload_size).unwrap_or(&[]);
            let mut entry_limits=Vec::new();let empty_compressed_extent=compressed&&(encoded==0||declared_decoded==0);
            if entry_version!=0x101{entry_limits.push(format!("CUDA entry version 0x{entry_version:x} is not supported."));}
            if compressed&&compression=="unsupported"{entry_limits.push("CUDA entry compression flags are unsupported.".into());}
            if empty_compressed_extent{entry_limits.push("Compressed CUDA entry has an empty declared extent.".into());}
            let mut decoded_payload=None;
            if entry_version==0x101&&compressed&&compression!="unsupported"&&!empty_compressed_extent&&analysis=="kernels"&&selected{
                let maximum=(*decode_budget).min(64*1024*1024usize);
                let decoded=match usize::try_from(declared_decoded){
                    Ok(expected)=>match compression{
                        "zstd"=>gpu_codec::decode_zstd_exact(payload,expected,maximum),
                        "lz4"=>gpu_codec::decode_lz4_block(payload,expected,maximum),
                        _=>Err("CUDA compression method is unsupported".into()),
                    },
                    Err(_)=>Err("CUDA decoded size exceeds the address space".into()),
                };
                match decoded{
                    Ok(bytes)=>decoded_payload=Some(bytes),
                    Err(error)=>{entry_limits.push(format!("CUDA compressed entry could not be decoded: {error}."));limitations.push(format!("CUDA compressed entry {child}: {error}."));root_complete=false;}
                }
            }
            if compressed&&analysis=="kernels"&&selected&&(compression=="unsupported"||empty_compressed_extent){root_complete=false;}
            let entry_kind=match kind{1=>"ptx",2=>"cubin",_=>"unknown"};let loc=gpu_location(Some(root_id),(position+width) as u64,payload_size as u64,section_index,section_name);let metadata=gpu_location(Some(root_id),position as u64,width as u64,section_index,section_name);
            let payload_digest=sha256_hex(payload);let decoded_digest=decoded_payload.as_ref().map(|value|sha256_hex(value));let row_sha=if analysis=="kernels"&&selected{decoded_digest.as_deref().or_else(||(!compressed).then_some(payload_digest.as_str()))}else{None};
            let mut object=gpu_object_row(&child,Some(root_id),entry_kind,if entry_version==0x101{target.as_deref()}else{None},analysis,selected,payload_size as u64,if entry_version==0x101{Some(if compressed{declared_decoded}else{padded as u64})}else{None},loc,metadata,row_sha,if entry_version==0x101{compression}else{"unsupported"},if compressed{Some(format!("cuda-flags:0x{flags:x}"))}else{None},Some(format!("0x{flags:x}")),entry_limits);
            object=gpu_replace_fields(&object,vec![("target",if entry_version==0x101{target.as_deref().map(jstr).unwrap_or(Null)}else{Null})]);objects.push(object);
            if entry_version==0x101&&!payload.is_empty(){
                let inspect=decoded_payload.as_deref().or_else(||(!compressed).then_some(payload));
                if let Some(inspect)=inspect{let child_ok=gpu_scan_decoded_payload(inspect,&format!("{child}/payload"),&child,0,analysis,object_ids,targets,objects,kernels,ptx_artifacts,limitations,decode_budget,depth+1);root_complete&=child_ok;}
                else if analysis=="kernels"&&selected{root_complete=false;}
            }else if analysis=="kernels"&&selected{root_complete=false;}
            position=payload_start+padded;entry_index+=1;
        }
        count+=1;base=end;while base<data.len()&&matches!(data[base],0|0xff){base+=1;}
    }
    if count==0{limitations.push("CUDA fatbinary magic was found but no complete header could be decoded.".into());return false;}root_complete
}

fn gpu_elf_facts(bytes:&[u8],object_id:&str,_analysis:&str)->Result<(Option<String>,Json,Json,Vec<Json>,bool,Vec<String>),String>{
    let elf=elf_info(bytes).ok_or("GPU code object is not a bounded ELF image")?;let mut kernels=Vec::new();let mut limitations=Vec::new();
    if elf.machine==190{
        let flags=if elf.class==2{read_u32(bytes,48,elf.little).unwrap_or(0)}else{read_u32(bytes,36,elf.little).unwrap_or(0)};let osabi=bytes.get(7).copied().unwrap_or(0);
        let arch=if osabi==0x33{flags&0xff}else if osabi==0x41&&elf.class==2&&elf.little&&(flags&0x00ff00ff)==2{(flags>>8)&0xff}else{0};
        let target=(arch>=10).then(||format!("sm_{arch}"));let cuda_header=jobj(vec![("os_abi",jnum(osabi as u64)),("flags",jstr(format!("0x{flags:08x}")),),("location",gpu_location(Some(object_id),0,if elf.class==2{64}else{52},0,""))]);
        let mut symbol_tables=0usize;let mut info_by_text=BTreeMap::<u32,Vec<usize>>::new();let mut shared_by_text=BTreeMap::<u32,Vec<usize>>::new();
        let mut register_facts=BTreeMap::<(u32,u32),BTreeMap<u32,Json>>::new();let mut metadata_bytes=0usize;let mut metadata_visits=0usize;let all_names_known=elf.sections.iter().all(|section|section.name_known);
        for (metadata_index,metadata_section) in elf.sections.iter().enumerate(){
            if metadata_section.kind==0x7000_0000&&metadata_section.name==".nv.info"{
                let Some(data)=section_data(bytes,metadata_section)else{limitations.push("CUBIN .nv.info register metadata is not file-backed.".into());continue;};
                metadata_bytes=metadata_bytes.saturating_add(data.len());if metadata_bytes>128*1024*1024{limitations.push("CUBIN CUDA metadata exceeds 128 MiB aggregate section reads.".into());break;}
                match gpu_cuda_info_records(data,elf.little){Ok(records)=>for (format,attribute,_value,data_at,data_len) in records{
                    metadata_visits+=1;if metadata_visits>262_144{limitations.push("CUBIN CUDA metadata exceeds 262144 aggregate record visits.".into());break;}
                    if format!=4||attribute!=0x2f{continue;}if data_len!=8{limitations.push("CUDA register-count record has an unsupported extent.".into());continue;}
                    let symbol=read_u32(data,data_at,elf.little).unwrap_or(u32::MAX);let count=read_u32(data,data_at+4,elf.little).unwrap_or(u32::MAX);let key=(metadata_section.link,symbol);
                    register_facts.entry(key).or_default().entry(count).or_insert_with(||gpu_location(Some(object_id),metadata_section.offset.saturating_add(data_at.saturating_sub(4) as u64),12,metadata_index,&metadata_section.name));
                },Err(error)=>limitations.push(format!("CUBIN .nv.info records are incomplete: {error}."))}
            }else if metadata_section.kind==0x7000_0000&&metadata_section.name.starts_with(".nv.info."){
                info_by_text.entry(metadata_section.info).or_default().push(metadata_index);
            }else if metadata_section.kind==8&&metadata_section.name.starts_with(".nv.shared."){
                shared_by_text.entry(metadata_section.info).or_default().push(metadata_index);
            }
        }
        for (section_index,section) in elf.sections.iter().enumerate(){if section.kind!=2&&section.kind!=11{continue;}symbol_tables+=1;
            let Some(symbols)=section_data(bytes,section)else{limitations.push(format!("CUBIN symbol table section {section_index} is not file-backed."));continue;};
            let Some(names_section)=elf.sections.get(section.link as usize).filter(|value|value.kind==3)else{limitations.push("CUBIN symbol table has no linked string table.".into());continue;};let Some(names)=section_data(bytes,names_section)else{limitations.push("CUBIN symbol string table is not file-backed.".into());continue;};
            let width=section.entry_size as usize;let minimum=if elf.class==2{24}else{16};if width<minimum||width==0||symbols.len()%width!=0{limitations.push("CUBIN symbol table entry width is malformed.".into());continue;}
            for (symbol_index,entry) in symbols.chunks_exact(width).enumerate(){let name_offset=read_u32(entry,0,elf.little).unwrap_or(u32::MAX) as usize;let(info,other,shndx)=if elf.class==2{(entry[4],entry[5],read_u16(entry,6,elf.little).unwrap_or(0) as usize)}else{(entry[12],entry[13],read_u16(entry,14,elf.little).unwrap_or(0) as usize)};
                if info&0xf!=2||other&0x10==0{continue;}let Some(text_section)=elf.sections.get(shndx).filter(|value|value.kind==1&&value.flags&4!=0)else{limitations.push("CUBIN kernel symbol has no executable section.".into());continue;};
                let Some(name)=c_string(names,name_offset)else{limitations.push("CUBIN kernel symbol name is outside its string table.".into());continue;};
                let kernel_id=format!("sym:{section_index}:{symbol_index}");let kernel=gpu_kernel_row(object_id,format!("{object_id}/{kernel_id}"),name.clone(),Some(name),"cuda-elf-metadata",gpu_location(Some(object_id),section.offset.saturating_add((symbol_index*width) as u64),width as u64,section_index,&section.name));
                let mut kernel_limitations=Vec::new();let mut parameter_source=Null;let mut register_source=Null;let mut shared_source=Null;let mut parameter_count=Null;let mut parameter_bytes=Null;let mut parameters=Vec::new();
                match info_by_text.get(&(shndx as u32)).map(Vec::as_slice).unwrap_or(&[]){
                    [info_index]=>{
                        let info_section=&elf.sections[*info_index];if let Some(info_data)=section_data(bytes,info_section){
                        metadata_bytes=metadata_bytes.saturating_add(info_data.len());if metadata_bytes>128*1024*1024{kernel_limitations.push("CUDA metadata exceeds 128 MiB aggregate section reads".into());}
                        else if let Ok(records)=gpu_cuda_info_records(info_data,elf.little){
                            let mut byte_declarations=std::collections::BTreeSet::new();let mut parameter_rows=Vec::<(u16,Json)>::new();let mut parameter_complete=true;
                            for (format,attribute,value,data_at,data_len) in records{metadata_visits+=1;if metadata_visits>262_144{parameter_complete=false;kernel_limitations.push("CUDA metadata exceeds 262144 aggregate record visits".into());break;}
                                if format==3&&attribute==0x19{byte_declarations.insert(value);}
                                if format!=4||!matches!(attribute,0x17|0x45){continue;}if data_len!=12||read_u32(info_data,data_at,elf.little)!=Some(0){parameter_complete=false;continue;}
                                let ordinal=read_u16(info_data,data_at+4,elf.little).unwrap_or(u16::MAX);let offset=read_u16(info_data,data_at+6,elf.little).unwrap_or(u16::MAX) as u64;let raw_size=read_u32(info_data,data_at+8,elf.little).unwrap_or(u32::MAX);let size=if attribute==0x45{raw_size as u64}else{(raw_size>>18) as u64};
                                let parameter=jobj(vec![("ordinal",jnum(ordinal as u64)),("name",Null),("offset",jnum(offset)),("size",jnum(size)),("type",Null),("hidden",Null)]);parameter_rows.push((ordinal,parameter));
                            }
                            let distinct_bytes=byte_declarations.iter().copied().collect::<Vec<_>>();if distinct_bytes.len()==1{parameter_bytes=jnum(distinct_bytes[0] as u64);}else if distinct_bytes.len()>1{kernel_limitations.push(format!("Conflicting CUDA argument-area byte declarations: {}; parameter_bytes remains unknown",distinct_bytes.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")));}
                            parameter_rows.sort_by_key(|(ordinal,_)|*ordinal);for (index,(ordinal,row)) in parameter_rows.into_iter().enumerate(){if ordinal as usize!=index{parameter_complete=false;}parameters.push(row);}
                            if !parameter_complete{kernel_limitations.push("CUDA parameter records have unsupported indices/sizes, duplicate ordinals or gaps; parameter count is unknown".into());}
                            if parameter_bytes!=Null&&parameters.iter().any(|row|{let offset=row.get("offset").ok().and_then(gpu_u64).unwrap_or(u64::MAX);let size=row.get("size").ok().and_then(gpu_u64).unwrap_or(u64::MAX);let total=gpu_u64(&parameter_bytes).unwrap_or(0);offset>total||size>total.saturating_sub(offset)}){kernel_limitations.push("CUDA parameter ranges disagree with the declared argument-area length; declarations do not establish a valid ABI layout".into());}
                            if parameter_complete&&(!parameters.is_empty()||parameter_bytes==jnum(0)){parameter_count=jnum(parameters.len() as u64);}
                            parameter_source=gpu_location(Some(object_id),info_section.offset,info_section.size,*info_index,&info_section.name);
                        }else{kernel_limitations.push("CUDA nv.info parameter records are malformed".into());}
                        }else{kernel_limitations.push("CUDA nv.info parameter section is not file-backed".into());}
                    }
                    []=>kernel_limitations.push("Exactly one matching CUDA nv.info parameter section was not available".into()),
                    _=>kernel_limitations.push("Multiple CUDA nv.info parameter sections match this text section".into()),
                }
                let global_key=(section_index as u32,symbol_index as u32);let register_rows=register_facts.get(&global_key);let register_values=register_rows.map(|values|values.keys().copied().collect::<Vec<_>>()).unwrap_or_default();let section_registers=text_section.info>>24;
                let physical=if register_values.len()==1{register_source=register_rows.and_then(|values|values.values().next().cloned()).unwrap_or(Null);Some(register_values[0])}else if register_values.is_empty()&&section_registers!=0{register_source=gpu_location(Some(object_id),text_section.header_offset,if elf.class==2{64}else{40},shndx,&text_section.name);Some(section_registers)}else{None};
                if register_values.len()>1{kernel_limitations.push("Conflicting CUDA register declarations; physical count remains unknown".into());}
                let physical=if register_values.len()==1&&section_registers!=0&&physical.is_some_and(|value|value!=section_registers){kernel_limitations.push("Conflicting CUDA register declarations; physical count remains unknown".into());None}else{physical};
                let shared=shared_by_text.get(&(shndx as u32)).map(Vec::as_slice).unwrap_or(&[]);let shared_bytes=if shared.len()==1{let selected=&elf.sections[shared[0]];shared_source=gpu_location(Some(object_id),selected.header_offset,if elf.class==2{64}else{40},shared[0],&selected.name);Some(selected.size)}else if shared.is_empty()&&all_names_known{Some(0)}else{if shared.len()>1{kernel_limitations.push("Multiple CUDA shared-memory sections match this text section".into());}None};
                if let Obj(mut fields)=kernel{
                    fields.insert("parameter_count".into(),parameter_count);fields.insert("parameter_bytes".into(),parameter_bytes);fields.insert("parameters".into(),Arr(parameters));fields.insert("shared_bytes".into(),shared_bytes.map(jnum).unwrap_or(Null));
                    if let Some(Obj(mut registers))=fields.get("registers").cloned(){registers.insert("physical".into(),physical.map(|value|jnum(value as u64)).unwrap_or(Null));fields.insert("registers".into(),Obj(registers));}
                    fields.insert("sources".into(),jobj(vec![("parameters",parameter_source),("registers",register_source),("shared",shared_source),("private",Null)]));
                    fields.insert("limitations".into(),Arr(kernel_limitations.iter().cloned().map(Str).collect()));kernels.push(Obj(fields));
                }
                limitations.extend(kernel_limitations);
            }
        }
        if symbol_tables==0{limitations.push("No CUBIN symbol table was available; kernel declaration coverage is unknown.".into());}
        Ok((target,cuda_header,Null,kernels,symbol_tables>0&&limitations.is_empty(),limitations))
    }else if elf.machine==224{
        let flags=if elf.class==2{read_u32(bytes,48,elf.little).unwrap_or(0)}else{read_u32(bytes,36,elf.little).unwrap_or(0)};let processor=gpu_amd_processor(flags).map(str::to_string);
        let mut note_rows=Vec::new();let mut metadata_rows=Vec::new();let mut note_targets=Vec::<String>::new();let mut incomplete=false;let mut invalid_target=false;
        for (section_index,section) in elf.sections.iter().enumerate(){if section.kind!=7&&!section.name.starts_with(".note"){continue;}let Some(notes)=section_data(bytes,section)else{incomplete=true;continue;};let mut cursor=0usize;
            while cursor+12<=notes.len(){let namesz=read_u32(notes,cursor,elf.little).unwrap_or(0) as usize;let descsz=read_u32(notes,cursor+4,elf.little).unwrap_or(0) as usize;let note_type=read_u32(notes,cursor+8,elf.little).unwrap_or(0);let name_at=cursor+12;let name_padded=namesz.checked_add(3).ok_or("AMDGPU note owner overflows")?&!3;let desc_at=name_at.checked_add(name_padded).ok_or("AMDGPU note descriptor overflows")?;let desc_end=desc_at.checked_add(descsz).ok_or("AMDGPU note size overflows")?;let padded_end=desc_at.checked_add(descsz.checked_add(3).ok_or("AMDGPU note padding overflows")?&!3).ok_or("AMDGPU note end overflows")?;
                if padded_end>notes.len(){incomplete=true;break;}let owner=notes.get(name_at..name_at+namesz).unwrap_or(&[]);let owner=owner.strip_suffix(&[0]).unwrap_or(owner);
                if owner==b"AMDGPU"&&note_type==32{let descriptor=&notes[desc_at..desc_end];let mut pos=0usize;let mut budget=0usize;let parsed=msgpack_value(descriptor,&mut pos,0,&mut budget)?;if pos!=descriptor.len(){return Err("AMDGPU metadata contains trailing MessagePack bytes".into());}
                    let target_field=fields(&parsed).ok().and_then(|map|map.get("amdhsa.target"));
                    let (target,target_state)=match target_field{None=>(None,"absent"),Some(Str(value))=>(Some(value.clone()),"declared"),Some(_)=>(None,"invalid")};
                    if let Some(value)=&target{note_targets.push(value.clone());}if target_state=="invalid"{invalid_target=true;incomplete=true;}
                    note_rows.push(jobj(vec![("target",target.clone().map(jstr).unwrap_or(Null)),("target_state",jstr(target_state)),("location",gpu_location(Some(object_id),section.offset+desc_at as u64,descsz as u64,section_index,&section.name))]));
                    if let Some(rows)=parsed.get("amdhsa.kernels").ok().and_then(|value|value.array().ok()){
                        for (kernel_index,row) in rows.iter().enumerate(){let Some(name)=gpu_text(row,".name")else{incomplete=true;continue;};let symbol=gpu_text(row,".symbol").map(str::to_string);let loc=gpu_location(Some(object_id),section.offset+desc_at as u64,descsz as u64,section_index,&section.name);
                            let kernel=gpu_kernel_row(object_id,format!("{object_id}/note:{section_index}:{cursor}:{kernel_index}"),name.to_string(),symbol,"amdgpu-metadata",loc.clone());
                            if let Obj(mut fields)=kernel{fields.insert("representation".into(),jstr("amdgpu-metadata"));fields.insert("parameter_bytes".into(),gpu_u64(&row.get(".kernarg_segment_size").unwrap_or(&Null)).map(jnum).unwrap_or(Null));fields.insert("shared_bytes".into(),gpu_u64(&row.get(".group_segment_fixed_size").unwrap_or(&Null)).map(jnum).unwrap_or(Null));fields.insert("private_bytes".into(),gpu_u64(&row.get(".private_segment_fixed_size").unwrap_or(&Null)).map(jnum).unwrap_or(Null));
                                if let Some(Obj(mut registers))=fields.get("registers").cloned(){for (key,name) in [("sgpr",".sgpr_count"),("vgpr",".vgpr_count"),("agpr",".agpr_count")]{registers.insert(key.into(),gpu_u64(&row.get(name).unwrap_or(&Null)).map(jnum).unwrap_or(Null));}fields.insert("registers".into(),Obj(registers));}
                                if let Some(args)=row.get(".args").ok().and_then(|value|value.array().ok()){fields.insert("parameter_count".into(),jnum(args.len() as u64));let mut parameters=Vec::new();for (ordinal,arg) in args.iter().enumerate(){parameters.push(jobj(vec![("ordinal",jnum(ordinal as u64)),("name",gpu_text(arg,".name").map(jstr).unwrap_or(Null)),("offset",gpu_u64(&arg.get(".offset").unwrap_or(&Null)).map(jnum).unwrap_or(Null)),("size",gpu_u64(&arg.get(".size").unwrap_or(&Null)).map(jnum).unwrap_or(Null)),("type",gpu_text(arg,".type_name").map(jstr).unwrap_or(Null)),("hidden",gpu_text(arg,".value_kind").map(|value|jbool(value.starts_with("hidden_"))).unwrap_or(Null))]));}fields.insert("parameters".into(),Arr(parameters));}
                                fields.insert("sources".into(),jobj(vec![("parameters",loc.clone()),("registers",loc.clone()),("shared",loc.clone()),("private",loc.clone())]));fields.insert("limitations".into(),Arr(vec![jstr("AMDGPU kernel resource fields are declarations from MessagePack metadata, not runtime verification.")]));kernels.push(Obj(fields));}
                        }
                    }else{incomplete=true;}
                    metadata_rows.push(parsed);
                }
                cursor=padded_end;
            }
        }
        let unique=note_targets.iter().cloned().collect::<std::collections::BTreeSet<_>>();let note_target=if unique.len()==1{unique.iter().next().cloned()}else{None};
        let note_processor=note_target.as_deref().and_then(gpu_amd_note_target).map(gpu_amd_target_processor).map(str::to_ascii_lowercase).filter(|value|value.starts_with("gfx"));
        let note_conflict=unique.len()>1;let processor_conflict=processor.as_deref().zip(note_processor.as_deref()).is_some_and(|(a,b)|a!=b);
        let target_conflict=invalid_target||note_conflict||processor_conflict;
        if invalid_target{limitations.push("AMDGPU note target is not a string; processor identity is unknown".into());}
        else if note_conflict{limitations.push("AMDGPU notes declare conflicting processor targets; processor identity is unknown".into());}
        else if processor_conflict{limitations.push("AMDGPU ELF processor flags conflict with target note metadata; processor identity is unknown".into());}
        let target=if target_conflict{None}else{note_target.or_else(||processor.clone())};
        let amd_metadata=jobj(vec![("flags",jstr(format!("0x{flags:08x}")),),("processor",processor.clone().map(jstr).unwrap_or(Null)),("header_location",gpu_location(Some(object_id),0,if elf.class==2{64}else{52},0,"")),("note_coverage",jstr(if incomplete||note_rows.is_empty(){"partial"}else{"complete"})),("notes",Arr(note_rows))]);
        if metadata_rows.is_empty(){limitations.push("No AMDGPU v3+ MessagePack kernel metadata was available.".into());}if unique.len()>1{limitations.push("AMDGPU notes declare conflicting processor targets.".into());}
        Ok((target,Null,amd_metadata,kernels,!incomplete&&!metadata_rows.is_empty()&&unique.len()<=1,limitations))
    }else{Err("ELF machine is not a CUDA or AMDGPU code object".into())}
}
fn gpu_bundle_aliases(id:&str)->Vec<String>{
    let Some((_,target))=id.split_once('-')else{return vec![id.to_string()]};let mut aliases=vec![id.to_string(),target.to_string()];
    if let Some((_,target_id))=target.split_once("--"){aliases.push(target_id.to_string());}
    if let Some(last)=target.rsplit('-').find(|part|!part.is_empty()){aliases.push(last.to_string());}
    aliases.sort();aliases.dedup();aliases
}
fn gpu_bundle_object(id:&str,bundle:&gpu_bundle::Bundle,section:&ElfSection,index:usize,selected_analysis:&str)->Json{
    let section_name=&section.name;let section_file_offset=section.offset.saturating_add(bundle.offset as u64);
    let location=gpu_location(None,section_file_offset,bundle.size as u64,index,section_name);
    let metadata=gpu_location(None,section_file_offset,bundle.metadata_size as u64,index,section_name);
    jobj(vec![("id",jstr(id)),("parent_id",Null),("kind",jstr(bundle.kind)),("target",Null),("payload_target",Null),
        ("cuda_target_header",Null),("amd_target_metadata",Null),("target_consistency",jstr("unknown")),("bundle_id",Null),
        ("compression",jstr("none")),("compression_id",Null),("encoded_size",jnum(bundle.size as u64)),("decoded_size",jnum(bundle.size as u64)),
        ("sha256",Null),("raw_flags",Null),("location",location),("metadata_location",metadata),
        ("inspection",jstr(if selected_analysis=="inventory"{"inventory"}else{"complete"})),("limitations",Arr(Vec::new()))])
}
fn gpu_opaque_bundle_entry(id:&str,parent:&str,entry:&gpu_bundle::Entry,target:&str,kind:&str,bundle_id:&str,section:&ElfSection,
    section_index:usize,selected:bool,analysis:&str,payload:&[u8],reason:&str)->Json{
    let location=gpu_location(Some(parent),entry.offset as u64,entry.size as u64,section_index,&section.name);
    let metadata=gpu_location(Some(parent),entry.metadata_offset as u64,entry.metadata_size as u64,section_index,&section.name);
    let inspection=if analysis=="inventory"{"inventory"}else if !selected{"not-selected"}else{"partial"};
    let limitations=if analysis=="kernels"&&selected{vec![jstr(reason)]}else{Vec::new()};
    jobj(vec![("id",jstr(id)),("parent_id",jstr(parent)),("kind",jstr(kind)),("target",if target.is_empty(){Null}else{jstr(target)}),
        ("payload_target",Null),("cuda_target_header",Null),("amd_target_metadata",Null),("target_consistency",jstr("unknown")),
        ("bundle_id",jstr(bundle_id)),("compression",jstr("none")),("compression_id",Null),("encoded_size",jnum(entry.size as u64)),
        ("decoded_size",jnum(payload.len() as u64)),("sha256",if selected&&analysis=="kernels"{jstr(sha256_hex(payload))}else{Null}),
        ("raw_flags",Null),("location",location),("metadata_location",metadata),("inspection",jstr(inspection)),
        ("limitations",Arr(limitations))])
}
fn gpu_bundle_section(data:&[u8],section:&ElfSection,section_index:usize,analysis:&str,object_ids:&[String],targets:&[String],
    objects:&mut Vec<Json>,kernels:&mut Vec<Json>,ptx_artifacts:&mut Vec<Json>,limitations:&mut Vec<String>,decode_budget:&mut usize)->Option<(bool,bool)>{
    let offload_scan=gpu_bundle::scan_offload_binary(data,4096);let scan=if offload_scan.found{offload_scan}else{gpu_bundle::scan(data,4096)};if !scan.found{return None;}
    let discovery_complete=scan.complete;let section_id=format!("file@section-{section_index}");let mut all_payloads_complete=scan.complete;
    if scan.bundles.is_empty(){
        limitations.extend(scan.problems);let selected=(object_ids.is_empty()||object_ids.iter().any(|id|id==&section_id))&&targets.is_empty();
        objects.push(native_gpu_section_object(section_id,&section.name,section_index,section.offset,section.size,section.header_offset,40,section.flags as u32,analysis,selected,true));
        return Some((false,false));
    }
    for (bundle_index,bundle) in scan.bundles.iter().enumerate(){
        if objects.len()>=8192{all_payloads_complete=false;limitations.push("GPU object inventory reached its 8192-row response limit; later entries are unknown.".into());break;}
        let bundle_id=format!("{section_id}/bundle-{bundle_index}");objects.push(gpu_bundle_object(&bundle_id,bundle,section,section_index,analysis));
        for (entry_index,entry) in bundle.entries.iter().enumerate(){
            if objects.len()>=8192{all_payloads_complete=false;limitations.push("GPU object inventory reached its 8192-row response limit; later entries are unknown.".into());break;}
            let child_id=format!("{bundle_id}/entry-{entry_index}");let Some(start)=bundle.offset.checked_add(entry.offset)else{all_payloads_complete=false;continue;};
            let Some(end)=start.checked_add(entry.size)else{all_payloads_complete=false;continue;};let Some(payload)=data.get(start..end)else{all_payloads_complete=false;continue;};
            let aliases=gpu_bundle_aliases(&entry.id);let selected_object=object_ids.is_empty()||object_ids.iter().any(|id|id==&section_id||id==&bundle_id||id==&child_id);
            let selected_target=targets.is_empty()||aliases.iter().any(|alias|targets.iter().any(|target|target==alias));let selected=selected_object&&selected_target;
            let target=entry.id.split_once('-').map(|(_,target)|target).unwrap_or("");let source_location=gpu_location(Some(&bundle_id),entry.offset as u64,entry.size as u64,section_index,&section.name);
            let metadata_location=gpu_location(Some(&bundle_id),entry.metadata_offset as u64,(24+entry.id.len()) as u64,section_index,&section.name);
            if entry.id.starts_with("host-"){
                objects.push(gpu_opaque_bundle_entry(&child_id,&bundle_id,entry,target,"host",&entry.id,section,section_index,selected,analysis,payload,"A host bundle entry is present in the GPU container."));
                continue;
            }
            let ptx_candidate=entry.image_kind==5||(payload.len()>=8&&payload.windows(8).any(|window|window==b".version")&&std::str::from_utf8(payload).is_ok());
            if ptx_candidate{
                if analysis=="kernels"&&selected{
                    if payload.len()>16*1024*1024||payload.len()>*decode_budget{
                        all_payloads_complete=false;objects.push(gpu_opaque_bundle_entry(&child_id,&bundle_id,entry,target,"ptx",&entry.id,section,section_index,selected,analysis,payload,
                            "Nested PTX payload exceeds the bounded decoded-text budget."));continue;
                    }
                    *decode_budget=decode_budget.saturating_sub(payload.len());
                    let inner_digest=sha256_hex(payload);
                    if let Some(parsed)=ptx::analyze(payload,&inner_digest,"kernels",&[],&[]){
                        let remapped=gpu_remap_identity(&parsed.object,"file@0",&child_id,&bundle_id);
                        let object=gpu_replace_fields(&remapped,vec![("bundle_id",jstr(&entry.id)),("location",source_location.clone()),
                            ("metadata_location",metadata_location.clone()),("target_consistency",jstr("unknown"))]);objects.push(object);
                        kernels.extend(parsed.kernels.iter().map(|row|gpu_remap_identity(row,"file@0",&child_id,&bundle_id)));
                        ptx_artifacts.extend(parsed.artifacts.iter().map(|row|gpu_remap_identity(row,"file@0",&child_id,&bundle_id)));
                        limitations.extend(parsed.limitations);
                        if parsed.payloads!="complete"{all_payloads_complete=false;}
                    }else{
                        all_payloads_complete=false;objects.push(gpu_opaque_bundle_entry(&child_id,&bundle_id,entry,target,"ptx",&entry.id,section,section_index,selected,analysis,payload,
                            "A nested PTX-looking payload did not satisfy the supported PTX declaration profile."));
                    }
                }else{
                    if analysis=="kernels"{all_payloads_complete=false;}
                    objects.push(gpu_opaque_bundle_entry(&child_id,&bundle_id,entry,target,"ptx",&entry.id,section,section_index,selected,analysis,payload,
                        "Nested PTX declarations were not requested or selected for kernel analysis."));
                }
                continue;
            }
            let inner_elf=elf_info(payload);let kind=inner_elf.as_ref().map(|elf|match elf.machine{190=>"cubin",224=>"amdgpu",_=>"elf"}).unwrap_or("unknown");
            let recursively_supported=inner_elf.as_ref().is_some_and(|elf|matches!(elf.machine,190|224))||payload.starts_with(b"CCOB")||payload.starts_with(&[0x50,0xed,0x55,0xba])||payload.starts_with(b"__CLANG_OFFLOAD_BUNDLE__");
            if recursively_supported{
                let child_complete=gpu_scan_decoded_payload(payload,&child_id,&bundle_id,entry.offset as u64,analysis,object_ids,targets,objects,kernels,ptx_artifacts,limitations,decode_budget,1);
                if analysis=="kernels"&&selected&&!child_complete{all_payloads_complete=false;}
                continue;
            }
            let reason=if inner_elf.is_some(){"Nested ELF code object boundaries and targets were decoded; kernel and resource records were not decoded."}
                else if payload.starts_with(b"CCOB"){"Compressed Clang offload bundles (CCOB) are not decompressed."}
                else if payload.starts_with(b"__CLANG_OFFLOAD_BUNDLE__"){"Nested Clang offload bundles inside an entry are not recursively decoded."}
                else if payload.starts_with(&[0x50,0xed,0x55,0xba])||entry.image_kind==4{"Nested CUDA fatbinary payloads are not decoded."}
                else{"The nested offload payload is not a supported PTX or ELF code object."};
            if analysis=="kernels"&&selected{all_payloads_complete=false;}
            objects.push(gpu_opaque_bundle_entry(&child_id,&bundle_id,entry,target,kind,&entry.id,section,section_index,selected,analysis,payload,reason));
        }
    }
    if !scan.complete{limitations.extend(scan.problems);}
    Some((discovery_complete,all_payloads_complete))
}

fn inspect_gpu_code_objects(args:&Json)->Result<Json,String>{
    strict_keys(args,&["path","analysis","expected_sha256","object_ids","targets","detail","view"])?;
    let path=required_text(args,"path")?;let analysis=optional_text(args,"analysis")?.unwrap_or_else(||"inventory".into());if !matches!(analysis.as_str(),"inventory"|"kernels"){return Err("analysis must be inventory or kernels".into());}
    let expected=optional_text(args,"expected_sha256")?;let object_ids=text_array(args,"object_ids")?;let targets=text_array(args,"targets")?;let detail=optional_text(args,"detail")?.unwrap_or_else(||"summary".into());
    if !matches!(detail.as_str(),"summary"|"complete"){return Err("detail must be summary or complete".into());}
    if fields(args)?.contains_key("object_ids")&&expected.is_none(){return Err("object_ids require expected_sha256".into());}
    if let Some(value)=&expected{if value.len()!=64||!value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err("expected_sha256 must be 64 lowercase hexadecimal characters".into());}}
    if detail=="complete"&&fields(args)?.contains_key("view"){return Err("view requires summary detail".into());}
    let view=if detail=="summary"{Some(gpu_view::input_view(args)?)}else{None};
    let bytes=read_bounded(&path,FILE_MAX_BYTES)?;let digest=sha256_hex(&bytes);
    if let Some(want)=&expected{if want!=&digest{return Err("The selected file SHA-256 does not match expected_sha256".into());}}
    let retained_key=gpu_retained_key(&path,&digest,args);
    if view.as_ref().and_then(|selected|selected.get("kind").and_then(Json::text).ok())==Some("gpu-code-objects"){
        if let Some((parent,report))=gpu_recall(&retained_key){
            let selected=view.as_ref().unwrap();let parent_id=required_text(&parent,"evidence_id")?;
            let projected=gpu_view::project(&report,&parent_id,selected)?;return Ok(gpu_view::evidence(&parent,projected,selected));
        }
    }
    let parsed_ptx=ptx::analyze(&bytes,&digest,&analysis,&object_ids,&targets);let is_ptx=parsed_ptx.is_some();
    let elf=elf_info(&bytes);let pe=pe_sections(&bytes);let format=if is_ptx{"ptx"}else if elf.is_some(){"elf"}else if pe.is_some(){"pe"}else{
        use crate::evidence_bundle::admission;
        return Err(admission::unsupported_target(
            "inspect_gpu_code_objects",
            &path,
            "No supported CUDA/HIP container or PTX declarations were identified",
            None,
        ));
    };
    let mut limitations=vec!["Static declarations only; no GPU execution, SASS disassembly, host launch correlation or runtime compatibility was verified.".to_string(),"Object IDs are positional identities scoped to artifact.sha256. Locations inside decoded objects name their containing object; they are not file offsets.".into()];let mut objects=Vec::new();let mut kernels=Vec::new();let mut ptx_artifacts=Vec::new();let mut discovery="partial";let payloads;let mut examined=0usize;let mut unknown_sections=0usize;
    if let Some(parsed)=parsed_ptx{
        objects.push(parsed.object);kernels=parsed.kernels;ptx_artifacts=parsed.artifacts;
        discovery=parsed.discovery;payloads=parsed.payloads;limitations.extend(parsed.limitations);
    }else{
        let mut recognized=0usize;let mut decoded_sections=0usize;let mut container_partial=false;let mut nested_payloads_complete=true;let mut direct_gpu_object=false;let mut gpu_decode_budget=64*1024*1024usize;
        if let Some(image)=elf.as_ref(){
            examined=image.sections.len();unknown_sections=image.sections.iter().filter(|s|!s.name_known).count();
            if image.machine==190||image.machine==224{
                let id="file@0";let kind=if image.machine==190{"cubin"}else{"amdgpu"};let (target,cuda_header,amd_metadata,found,complete,issues)=gpu_elf_facts(&bytes,id,&analysis).unwrap_or((None,Null,Null,Vec::new(),false,vec!["GPU ELF kernel metadata could not be decoded.".into()]));
                let selected=(object_ids.is_empty()||object_ids.iter().any(|v|v==id))&&(targets.is_empty()||target.as_ref().is_some_and(|value|targets.iter().any(|wanted|wanted==value)));
                let loc=gpu_location(None,0,bytes.len() as u64,0,"");let metadata_location=gpu_location(None,0,if image.class==2{64}else{52},0,"");
                let mut object=gpu_object_row(id,None,kind,target.as_deref(),&analysis,selected,bytes.len() as u64,Some(bytes.len() as u64),loc,metadata_location,if analysis=="kernels"&&selected{Some(&digest)}else{None},"none",None,None,if analysis=="kernels"&&selected{issues.clone()}else{Vec::new()});
                object=gpu_replace_fields(&object,vec![("cuda_target_header",cuda_header),("amd_target_metadata",amd_metadata)]);objects.push(object);
                if analysis=="kernels"&&selected{kernels.extend(found);limitations.extend(issues);}
                recognized=1;direct_gpu_object=true;discovery=if complete{"complete"}else{"partial"};
            }else{
                for (section_index,section) in image.sections.iter().enumerate(){
                    if section.name.is_empty(){continue;}
                    if !is_gpu_section(&section.name){continue;}recognized+=1;
                    let selected=(object_ids.is_empty()||object_ids.iter().any(|v|v==&format!("file@section-{section_index}")))&&targets.is_empty();
                    let Some(data)=section_data(&bytes,section)else{container_partial=true;limitations.push(format!("GPU section {section_index} has no supported file-backed range."));continue;};
                    if data.starts_with(b"CCOB"){
                        let id=format!("file@section-{section_index}");let object_selected=object_ids.is_empty()||object_ids.iter().any(|value|value==&id);let encoded_digest=sha256_hex(data);
                        match decode_ccob(data,64*1024*1024){
                            Ok(decoded)=>{let decoded_digest=sha256_hex(&decoded.decoded);let compression_id=format!("ccob:{}:{}",decoded.version,decoded.method);let location=gpu_location(None,section.offset,decoded.total as u64,section_index,&section.name);let metadata=gpu_location(None,section.offset,decoded.width as u64,section_index,&section.name);
                                objects.push(gpu_object_row(&id,None,"hip-bundle",None,&analysis,object_selected,(decoded.total-decoded.width) as u64,Some(decoded.declared),location,metadata,Some(&decoded_digest),if decoded.method==0{"zlib"}else{"zstd"},Some(compression_id),None,Vec::new()));
                                let child_id=format!("{id}/decoded");let child_complete=gpu_scan_decoded_payload(&decoded.decoded,&child_id,&id,0,&analysis,&object_ids,&targets,&mut objects,&mut kernels,&mut ptx_artifacts,&mut limitations,&mut gpu_decode_budget,1);
                                let _=encoded_digest;decoded_sections+=1;nested_payloads_complete&=child_complete;container_partial|=!child_complete;continue;
                            }
                            Err(error)=>{limitations.push(format!("CCOB section {section_index} could not be decoded: {error}."));objects.push(gpu_object_row(&id,None,"hip-bundle",None,&analysis,object_selected,data.len().saturating_sub(20) as u64,None,gpu_location(None,section.offset,section.size,section_index,&section.name),gpu_location(None,section.offset,20,section_index,&section.name),Some(&encoded_digest),"unsupported",Some("ccob:unavailable".into()),None,vec![error]));container_partial=true;continue;}
                        }
                    }
                    if data.starts_with(&[0x50,0xed,0x55,0xba]){
                        let id=format!("file@section-{section_index}");let complete=gpu_cuda_fatbinary(data,&id,None,section.offset,section_index,&section.name,&analysis,&object_ids,&targets,&mut objects,&mut kernels,&mut ptx_artifacts,&mut limitations,&mut gpu_decode_budget,0);
                        decoded_sections+=1;container_partial|=!complete;nested_payloads_complete&=complete;continue;
                    }
                    if let Some((complete,payloads_complete))=gpu_bundle_section(data,section,section_index,&analysis,&object_ids,&targets,&mut objects,&mut kernels,&mut ptx_artifacts,&mut limitations,&mut gpu_decode_budget){
                        decoded_sections+=1;container_partial|=!complete;nested_payloads_complete&=payloads_complete;continue;
                    }
                    container_partial=true;objects.push(native_gpu_section_object(format!("file@section-{section_index}"),&section.name,section_index,section.offset,section.size,
                        section.header_offset,if image.class==2{64}else{40},section.flags as u32,&analysis,selected,true));
                }
                discovery=if unknown_sections>0||container_partial||decoded_sections<recognized{"partial"}else{"complete"};
            }
        }else if let Some(sections)=pe.as_ref(){
            examined=sections.len();unknown_sections=sections.iter().filter(|s|s.name.is_empty()).count();
            for section in sections{
                if section.name.is_empty()||!is_gpu_section(&section.name){continue;}recognized+=1;
                let selected=(object_ids.is_empty()||object_ids.iter().any(|v|v==&format!("file@section-{}",section.index)))&&targets.is_empty();
                if !section.file_backed{limitations.push(format!("GPU section {} is not fully file-backed and was not added as a source range.",section.index));continue;}
                container_partial=true;
                objects.push(native_gpu_section_object(format!("file@section-{}",section.index),&section.name,section.index,section.offset,section.size,
                    section.header_offset as u64,40,section.flags,&analysis,selected,true));
            }
            discovery=if unknown_sections>0||container_partial{"partial"}else{"complete"};
        }
        if recognized>0{
            if decoded_sections<recognized&&!direct_gpu_object{limitations.push("One or more recognized GPU sections did not contain a supported uncompressed Clang offload bundle.".into());}
            payloads=if analysis=="inventory"{"not-requested"}else if !direct_gpu_object&&decoded_sections==recognized&&nested_payloads_complete&&!container_partial{"complete"}else{"partial"};
            if (!object_ids.is_empty()||!targets.is_empty())&&decoded_sections<recognized&&!direct_gpu_object{limitations.push("GPU target filters could not be applied to sections whose target metadata was not decoded.".into());}
        }else{payloads=if analysis=="inventory"{"not-requested"}else{"complete"};}
        if unknown_sections>0{limitations.push("Some native section names are unknown; GPU container discovery is partial.".into());}
    }
    let result=jobj(vec![("artifact",jobj(vec![("path",jstr(&path)),("file_size",jnum(bytes.len() as u64)),("sha256",jstr(&digest)),("bytes_read",jnum(bytes.len() as u64))])),
        ("format",jstr(format)),("analysis",jstr(&analysis)),("objects",Arr(objects)),("kernels",Arr(kernels)),("ptx_artifacts",Arr(ptx_artifacts)),
        ("coverage",jobj(vec![("discovery_scope",jstr("supported-section-names-and-standalone-formats")),("discovery",jstr(discovery)),("payloads",jstr(payloads)),("examined_sections",jnum(examined as u64)),("unknown_section_names",jnum(unknown_sections as u64))])),
        ("limitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let mut parameters=vec![("path",jstr(&path)),("analysis",jstr(&analysis))];
    for key in ["expected_sha256","object_ids","targets"]{if let Some(value)=fields(args)?.get(key){parameters.push((key,value.clone()));}}
    let parent=evidence("inspect_gpu_code_objects",&path,&digest,"file",result.clone(),jobj(parameters),limitations,vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])]);
    if detail=="complete"{Ok(parent)}else{gpu_retain(&parent,&result,retained_key);let selected=view.unwrap_or_else(||jobj(vec![("kind",jstr("summary"))]));let parent_id=required_text(&parent,"evidence_id")?;let projected=gpu_view::project(&result,&parent_id,&selected)?;Ok(gpu_view::evidence(&parent,projected,&selected))}
}

#[derive(Clone)]
struct Program { kind:u32, flags:u32, offset:u64, vaddr:u64, paddr:u64, file_size:u64, memory_size:u64, align:u64 }
fn elf_programs(bytes:&[u8],elf:&ElfInfo)->Option<Vec<Program>>{
    let mut out=Vec::new();let stride=elf.phentsize as usize;if elf.phnum==0{return Some(out);}
    if stride < if elf.class==2{56}else{32}{return None;}
    let start=usize::try_from(elf.phoff).ok()?;let end=start.checked_add(stride.checked_mul(elf.phnum as usize)?)?;if end>bytes.len(){return None;}
    for i in 0..elf.phnum as usize{let at=start+i*stride;
        let (kind,flags,offset,vaddr,paddr,file_size,memory_size,align)=if elf.class==2{
            (read_u32(bytes,at,elf.little)?,read_u32(bytes,at+4,elf.little)?,read_u64(bytes,at+8,elf.little)?,read_u64(bytes,at+16,elf.little)?,read_u64(bytes,at+24,elf.little)?,read_u64(bytes,at+32,elf.little)?,read_u64(bytes,at+40,elf.little)?,read_u64(bytes,at+48,elf.little)?)
        }else{
            (read_u32(bytes,at,elf.little)?,read_u32(bytes,at+24,elf.little)?,read_u32(bytes,at+4,elf.little)? as u64,read_u32(bytes,at+8,elf.little)? as u64,read_u32(bytes,at+12,elf.little)? as u64,read_u32(bytes,at+16,elf.little)? as u64,read_u32(bytes,at+20,elf.little)? as u64,read_u32(bytes,at+28,elf.little)? as u64)
        };
        out.push(Program{kind,flags,offset,vaddr,paddr,file_size,memory_size,align});
    }
    Some(out)
}

fn core_address_context(bytes:&[u8],programs:&[Program],address:u64,read_limit:usize)->Json{
    for (index,program) in programs.iter().enumerate(){
        if program.kind!=1||address<program.vaddr||address>=program.vaddr.saturating_add(program.memory_size){continue;}
        let displacement=address-program.vaddr;let file_available=displacement<program.file_size;
        let file_offset=if file_available{program.offset.checked_add(displacement)}else{None};
        let captured=file_offset.and_then(|off|usize::try_from(off).ok()).and_then(|start|{
            let available=usize::try_from(program.file_size.saturating_sub(displacement)).ok()?;
            let take=available.min(read_limit);let end=start.checked_add(take)?;bytes.get(start..end).map(|raw|(start,raw))
        });
        let memory=if let Some((start,raw))=captured{
            jobj(vec![("status",jstr("file-backed")),("location",range(start,raw.len())),("bytes_base64",jstr(base64(raw))), ("bytes",jnum(raw.len() as u64))])
        }else{
            jobj(vec![("status",jstr(if file_available{"range-unavailable"}else{"not-file-backed"})),("location",Null),("bytes_base64",Null),("bytes",jnum(0))])
        };
        return jobj(vec![("status",jstr("mapped")),("address",jstr(hex_u64(address))),
            ("segment_index",jnum(index as u64)),("segment_virtual_address",jstr(hex_u64(program.vaddr))),
            ("segment_memory_bytes",jstr(hex_u64(program.memory_size)),),("segment_file_bytes",jstr(hex_u64(program.file_size))),
            ("segment_flags",jstr(hex_u64(program.flags as u64))), ("memory",memory)]);
    }
    jobj(vec![("status",jstr("unmapped")),("address",jstr(hex_u64(address))),
        ("segment_index",Null),("segment_virtual_address",Null),("segment_memory_bytes",Null),
        ("segment_file_bytes",Null),("segment_flags",Null),("memory",Null)])
}

struct CoreDebuggerScratch(PathBuf);
impl Drop for CoreDebuggerScratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}

fn inspect_core_debugger(path:&str,bytes:&[u8],architecture:&str,timeout_ms:u64,limits:Option<&Json>,pid:i64)->Json{
    let unavailable=|reason:&str|jobj(vec![("status",jstr("unavailable")),("requested",jbool(true)),("reason",jstr(reason))]);
    let Some(gdbinit)=std::env::var_os("REA_PWNDBG_GDBINIT")else{return unavailable("REA_PWNDBG_GDBINIT is not configured")};let Some(venv)=std::env::var_os("REA_PWNDBG_VENV_PATH")else{return unavailable("REA_PWNDBG_VENV_PATH is not configured")};
    let gdb=std::env::var_os("REA_PWNDBG_GDB").unwrap_or_else(||"/usr/bin/gdb".into());let gdb_path=PathBuf::from(&gdb);let init_path=PathBuf::from(&gdbinit);let venv_path=PathBuf::from(&venv);
    if !gdb_path.is_absolute()||!init_path.is_absolute()||!venv_path.is_absolute()||!gdb_path.is_file()||!init_path.is_file()||!venv_path.is_dir(){return unavailable("Configured GDB, gdbinit, or Pwndbg virtual environment is unavailable");}
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|value|value.as_nanos()).unwrap_or(0);
    let scratch=crate::root_hygiene::runtime_scratch_root();if fs::create_dir_all(&scratch).is_err(){return unavailable("Could not create an isolated core-debugger directory");}let root=scratch.join(format!("rea-core-context-{}-{nonce:x}",std::process::id()));if fs::create_dir(&root).is_err(){return unavailable("Could not create an isolated core-debugger directory");}let _scratch=CoreDebuggerScratch(root.clone());
    let debugger=root.join("debugger");let snapshot=root.join("object.snapshot");if fs::create_dir(&debugger).is_err()||fs::create_dir(debugger.join("no-libraries")).is_err()||fs::create_dir(root.join("cache")).is_err()||fs::create_dir(root.join("config")).is_err(){return unavailable("Could not create the isolated core-debugger layout");}
    let mut captured=match OpenOptions::new().write(true).create_new(true).open(&snapshot){Ok(file)=>file,Err(_)=>return unavailable("Could not create the captured core snapshot")};if captured.write_all(bytes).is_err(){return unavailable("Could not write the captured core snapshot");}drop(captured);
    const PYTHON:&str=r#"import json,os,pathlib,resource,gdb
def main():
    request_limits=json.loads(os.environ['REA_PWNDBG_LIMITS'])
    effective={}
    for name,kind,maximum in [('address_space_bytes',resource.RLIMIT_AS,request_limits['address_space_bytes']),('cpu_seconds',resource.RLIMIT_CPU,request_limits['cpu_seconds']),('file_size_bytes',resource.RLIMIT_FSIZE,request_limits['file_size_bytes'])]:
        soft,hard=resource.getrlimit(kind)
        finite=[maximum]+[value for value in (soft,hard) if value!=resource.RLIM_INFINITY]
        value=min(finite)
        resource.setrlimit(kind,(value,hard))
        effective[name]=value
    if gdb.selected_inferior().connection is not None:
        raise RuntimeError('GDB already has an inferior connection')
    for command in ['set auto-load off','set debuginfod enabled off','set auto-solib-add off','set history save off','set pagination off','set target-file-system-kind unix','set sysroot ./no-libraries','set solib-search-path ./no-libraries','set debug-file-directory ./no-libraries']:
        gdb.execute(command,to_string=True)
    entry=os.environ['REA_PWNDBG_GDBINIT']
    exec(compile(pathlib.Path(entry).read_bytes(),entry,'exec'),{'__name__':'__main__','__file__':entry})
    import pwndbg.aglib.vmmap
    import pwndbg.lib.version
    version=pwndbg.lib.version.__version__
    if version!='2026.09.15' and not version.startswith('2026.09.15 build: '):
        raise RuntimeError('Unsupported Pwndbg version: '+str(version))
    architecture=os.environ['REA_CORE_ARCH']
    profile={'x86_64-little-endian':'i386:x86-64','aarch64-little-endian':'aarch64'}.get(architecture)
    if profile is None:
        raise RuntimeError('Unsupported recorded-core architecture')
    gdb.execute('set context-sections ""',to_string=True)
    gdb.execute('exec-file /proc/self/exe',to_string=True)
    gdb.execute('set architecture '+profile,to_string=True)
    gdb.execute('core-file ../object.snapshot',to_string=True)
    gdb.execute('file',to_string=True)
    inferior=gdb.selected_inferior()
    if inferior.connection is None or inferior.connection.type!='core' or gdb.current_progspace().filename is not None:
        raise RuntimeError('Core-only GDB boundary was not established')
    maps=[]
    for page in pwndbg.aglib.vmmap.get():
        flags=int(page.flags)
        maps.append({'start':hex(int(page.start)),'end':hex(int(page.end)),'offset':hex(int(page.offset)),'reported_flags':flags,'permissions':{'read':bool(flags&4),'write':bool(flags&2),'execute':bool(flags&1)} if 1<=flags<=7 else None,'pathname_display':str(page.objfile or ''),'current_file_identity':'unknown'})
    result={'status':'available','gdb_version':gdb.VERSION,'pwndbg_version':version,'connection':'core','executable':None,'historical_pid':int(inferior.pid or 0),'reported_limits':effective,'maps':maps,'confidence':'derived','completeness':'unknown'}
    print('REA_PWNDBG_RESULT='+json.dumps(result,separators=(',',':')))
try:
    main()
except Exception as error:
    print('REA_PWNDBG_RESULT='+json.dumps({'status':'unavailable','requested':True,'reason':type(error).__name__+': '+str(error)},separators=(',',':')))
"#;
    let script=debugger.join("core_context.py");if fs::write(&script,PYTHON).is_err(){return unavailable("Could not write the bounded core-debugger helper");}
    let limit=|key:&str,default:u64|limits.and_then(|value|value.get(key).ok()).and_then(gpu_u64).unwrap_or(default);
    let address_limit=limit("address_space_bytes",3*1024*1024*1024);let cpu_limit=limit("cpu_seconds",30);let file_limit=limit("file_bytes",64*1024*1024);
    let limit_json=format!("{{\"address_space_bytes\":{address_limit},\"cpu_seconds\":{cpu_limit},\"file_size_bytes\":{file_limit}}}");
    let mut command=std::process::Command::new(&gdb_path);command.current_dir(&debugger).args(["--batch","--nx","--nh","--quiet","-iex","set auto-load off","-iex","set debuginfod enabled off","-iex","set auto-solib-add off","-ex","python exec(compile(open('core_context.py','rb').read(), 'core_context.py', 'exec'), {'__name__':'__main__'})"])
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
        .env("REA_PWNDBG_GDBINIT",&init_path).env("PWNDBG_VENV_PATH",&venv_path).env("PWNDBG_NO_AUTOUPDATE","1").env("PWNLIB_NOTERM","1").env("TERM","dumb")
        .env("REA_PWNDBG_LIMITS",limit_json).env("REA_CORE_ARCH",architecture).env("HOME",&root).env("XDG_CACHE_HOME",root.join("cache")).env("XDG_CONFIG_HOME",root.join("config"))
        .env("PYTHONNOUSERSITE","1").env("OPENBLAS_NUM_THREADS","1").env("OMP_NUM_THREADS","1");
    #[cfg(windows)]{use std::os::windows::process::CommandExt;command.creation_flags(0x08000000);}
    let Ok(mut child)=command.spawn()else{return unavailable("Selected GDB could not start")};let Some(stdout)=child.stdout.take()else{return unavailable("Could not capture GDB output")};let Some(stderr)=child.stderr.take()else{return unavailable("Could not capture GDB diagnostics")};
    let stdout_reader=std::thread::spawn(move||{let mut value=Vec::new();let _=stdout.take(16*1024*1024+1).read_to_end(&mut value);value});let stderr_reader=std::thread::spawn(move||{let mut value=Vec::new();let _=stderr.take(1024*1024+1).read_to_end(&mut value);value});
    let deadline=std::time::Instant::now()+std::time::Duration::from_millis(timeout_ms.min(300_000));let status=loop{match child.try_wait(){Ok(Some(status))=>break Some(status),Ok(None)=>(),Err(_)=>break None}if std::time::Instant::now()>=deadline{let _=child.kill();let _=child.wait();break None;}std::thread::sleep(std::time::Duration::from_millis(20));};
    let stdout=stdout_reader.join().ok().unwrap_or_default();let stderr=stderr_reader.join().ok().unwrap_or_default();let stdout=String::from_utf8_lossy(&stdout).to_string();let stderr=String::from_utf8_lossy(&stderr).to_string();
    let diagnostics=jobj(vec![("stdout",jstr(stdout.chars().take(32_768).collect::<String>())),("stderr",jstr(stderr.chars().take(32_768).collect::<String>())),("truncated",jbool(stdout.len()>32_768||stderr.len()>32_768))]);
    if !status.is_some_and(|value|value.success()){return unavailable(if status.is_none(){"GDB timed out or could not be reaped"}else{"GDB rejected the selected core context"});}
    let Some(serialized)=stdout.lines().find_map(|line|line.strip_prefix("REA_PWNDBG_RESULT="))else{return unavailable("GDB returned no structured Pwndbg core result");};
    let Ok(parsed)=super::parse(serialized)else{return unavailable("Pwndbg returned malformed structured core data");};
    if parsed.get("status").and_then(Json::text).ok()!=Some("available"){return parsed;}
    let _=path;let _=pid;
    gpu_replace_fields(&parsed,vec![("diagnostics",diagnostics)])
}

fn inspect_recorded_crash(args:&Json)->Result<Json,String>{
    strict_keys(args,&["path","include_debugger_context","pwntools_timeout_ms","producer_limits"])?;
    let path=required_text(args,"path")?;let include_debugger=optional_bool(args,"include_debugger_context",false)?;
    let _timeout=optional_u64(args,"pwntools_timeout_ms",30_000,1,i32::MAX as u64)?;
    let mut input_limit=32*1024*1024;
    if let Some(limits)=fields(args)?.get("producer_limits"){strict_keys(limits,&["input_bytes","output_bytes","diagnostic_bytes","address_space_bytes","file_bytes","cpu_seconds"])?;for key in ["input_bytes","output_bytes","diagnostic_bytes","address_space_bytes","file_bytes","cpu_seconds"]{if fields(limits)?.contains_key(key){let v=as_u64(limits,key)?;if v==0||v>9_007_199_254_740_991{return Err(format!("producer_limits.{key} is outside its supported range"));}if key=="input_bytes"{input_limit=v;}}}}
    let bytes=read_bounded(&path,input_limit)?;let digest=sha256_hex(&bytes);let elf=elf_info(&bytes).ok_or("Selected input is not an ELF core image")?;
    if elf.kind!=4||!elf.little{return Err("Selected ELF is not a supported little-endian core image".into());}
    let arch=match elf.machine{62=>"x86_64-little-endian",183=>"aarch64-little-endian",_=>return Err("Recorded core architecture is not supported".into())};
    let programs=elf_programs(&bytes,&elf).ok_or("ELF program-header table is malformed")?;let mut segments=Vec::new();let mut notes=Vec::new();let mut note_padding=Vec::new();let mut threads=Vec::new();let mut signals=Vec::new();let mut note_idx=0usize;
    for (seg_idx,p) in programs.iter().enumerate(){
        if p.kind==1&&p.file_size>p.memory_size{return Err("Recorded PT_LOAD file size exceeds memory size".into());}
        if p.file_size>0&&p.offset.checked_add(p.file_size).map_or(true,|e|e>bytes.len() as u64){return Err("ELF segment file range exceeds the selected core".into());}
        let header_at=elf.phoff as usize+seg_idx*elf.phentsize as usize;
        segments.push(jobj(vec![("index",jnum(seg_idx as u64)),("type",jnum(p.kind as u64)),("type_id",jnum(p.kind as u64)),("header_location",jobj(vec![("offset",jstr(hex_u64(header_at as u64))),("bytes",jstr(hex_u64(elf.phentsize as u64)))])),
            ("offset",jstr(hex_u64(p.offset))),("file_size",jstr(hex_u64(p.file_size))),("memory_size",jstr(hex_u64(p.memory_size))),("virtual_address",jstr(hex_u64(p.vaddr))),("physical_address",jstr(hex_u64(p.paddr)),),("alignment",jstr(hex_u64(p.align))),("flags",jstr(hex_u64(p.flags as u64))),("file_backing",jstr(if p.file_size>0{"file"}else{"none"}))]));
        if p.kind!=4{continue;}
        let start=usize::try_from(p.offset).map_err(|_|"note segment offset is too large")?;let size=usize::try_from(p.file_size).map_err(|_|"note segment size is too large")?;let end=start.checked_add(size).ok_or("note segment exceeds input")?;let data=bytes.get(start..end).ok_or("note segment exceeds input")?;let mut cursor=0usize;
        while cursor+12<=data.len(){if data[cursor..].iter().all(|b|*b==0){break;}let namesz=read_u32(data,cursor,elf.little).unwrap_or(0) as usize;let descsz=read_u32(data,cursor+4,elf.little).unwrap_or(0) as usize;let typ=read_u32(data,cursor+8,elf.little).unwrap_or(0);let name_start=cursor+12;let name_pad=(namesz.checked_add(3).ok_or("note name padding overflows")?)&!3;let desc_pad=(descsz.checked_add(3).ok_or("note descriptor padding overflows")?)&!3;let name_end=name_start.checked_add(namesz).ok_or("note name overflows")?;let desc_start=name_start.checked_add(name_pad).ok_or("note descriptor overflows")?;let desc_end=desc_start.checked_add(descsz).ok_or("note descriptor overflows")?;let record_end=desc_start.checked_add(desc_pad).ok_or("note padding overflows")?;
            if name_end>data.len()||desc_end>data.len()||record_end>data.len(){return Err("ELF note record is truncated".into());}
            let owner=&data[name_start..name_end];let desc=&data[desc_start..desc_end];let global= start+cursor;let owner_global=start+name_start;let desc_global=start+desc_start;
            let display=if owner.is_empty(){None}else{let n=owner.iter().position(|b|*b==0).ok_or("ELF note owner is not terminated")?;Some(String::from_utf8_lossy(&owner[..n]).into_owned())};
            let note=jobj(vec![("index",jnum(note_idx as u64)),("segment_index",jnum(seg_idx as u64)),("type",jnum(typ as u64)),("type_id",jnum(typ as u64)),
                ("location",jobj(vec![("offset",jstr(hex_u64(global as u64))),("bytes",jstr(hex_u64(record_end as u64-cursor as u64)))])),
                ("owner_location",jobj(vec![("offset",jstr(hex_u64(owner_global as u64))),("bytes",jstr(hex_u64(namesz as u64)))])),("owner_bytes_base64",jstr(base64(owner))),("owner_display",display.clone().map(jstr).unwrap_or(Null)),
                ("descriptor_location",jobj(vec![("offset",jstr(hex_u64(desc_global as u64))),("bytes",jstr(hex_u64(descsz as u64)))])),("descriptor_bytes_base64",jstr(base64(desc)))]);
            let is_core=owner==b"CORE\0";
            if is_core&&typ==1{
                let regs=if elf.machine==62{vec!["r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs"]}else{vec!["x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","x18","x19","x20","x21","x22","x23","x24","x25","x26","x27","x28","x29","x30","sp","pc","pstate"]};
                if desc.len()<112+regs.len()*8{return Err("Linux PRSTATUS note is shorter than its declared register profile".into());}
                let mut register_rows=Vec::new();for (idx,name) in regs.iter().enumerate(){let at=112+idx*8;let value=read_u64(desc,at,true).unwrap();register_rows.push(jobj(vec![("name",jstr(*name)),("value",jstr(hex_u64(value))),("location",jobj(vec![("offset",jstr(hex_u64((desc_global+at) as u64))),("bytes",jstr(hex_u64(8)))]))]));}
                let signal=read_u16(desc,12,true).unwrap_or(0) as i16 as i64;let pid=read_u32(desc,32,true).unwrap_or(0) as i32;
                let pc_index=if elf.machine==62{16usize}else{32usize};let sp_index=if elf.machine==62{19usize}else{31usize};
                let pc=read_u64(desc,112+pc_index*8,true).unwrap_or(0);let sp=read_u64(desc,112+sp_index*8,true).unwrap_or(0);
                let context=jobj(vec![("note_index",jnum(note_idx as u64)),("historical_pid",jint(pid as i64)),
                    ("program_counter",jstr(hex_u64(pc))),("stack_pointer",jstr(hex_u64(sp))),
                    ("program_counter_mapping",core_address_context(&bytes,&programs,pc,16)),
                    ("stack_mapping",core_address_context(&bytes,&programs,sp,128))]);
                let mut thread_fields=vec![("note_index",jnum(note_idx as u64)),("historical_pid",jint(pid as i64)),("recorded_current_signal",jint(signal)),("registers",Arr(register_rows))];
                if include_debugger{thread_fields.push(("debugger_context",context));}
                threads.push(jobj(thread_fields));
            }
            if is_core&&typ==0x53494749{
                if desc.len()<16{return Err("Linux SIGINFO note is too short to decode".into());}
                let signo=read_u32(desc,0,true).unwrap() as i32;let code=read_u32(desc,8,true).unwrap() as i32;let errno=read_u32(desc,4,true).unwrap() as i32;
                let known=signo==11&&(code==1||code==2)&&desc.len()>=24;let addr=if known{read_u64(desc,16,true).map(|x|jstr(hex_u64(x))).unwrap_or(Null)}else{Null};
                signals.push(jobj(vec![("note_index",jnum(note_idx as u64)),("number",jint(signo as i64)),("code",jint(code as i64)),("errno",jint(errno as i64)),("fault_address",addr),("fault_address_meaning",jstr(if known{"recorded-sigsegv-address"}else{"unknown"})),("thread_association",jstr("unknown"))]));
            }
            notes.push(note);note_idx+=1;cursor=record_end;
        }
        if cursor<data.len(){let trailing=&data[cursor..];note_padding.push(jobj(vec![("segment_index",jnum(seg_idx as u64)),("location",jobj(vec![("offset",jstr(hex_u64((start+cursor) as u64))),("bytes",jstr(hex_u64(trailing.len() as u64)))])),("bytes_base64",jstr(base64(trailing)))]));}
    }
    let mut limitations=vec!["Recorded bytes were parsed statically; no target process was started.".to_string(),"Recorded note interpretation completeness remains unknown.".into()];
    if !include_debugger{limitations.push("Mapping context was not requested.".into());}
    let historical_pid=threads.first().and_then(|thread|thread.get("historical_pid").ok()).and_then(|value|if let Num(raw)=value{raw.parse::<i64>().ok()}else{None}).unwrap_or(0);
    let debugger=if include_debugger{inspect_core_debugger(&path,&bytes,arch,_timeout,fields(args)?.get("producer_limits"),historical_pid)}else{jobj(vec![("status",jstr("not-requested"))])};
    if include_debugger{limitations.push(if debugger.get("status").and_then(Json::text).ok()==Some("available"){"Core-only GDB/pwndbg enrichment used the supplied core; target execution was not performed.".into()}else{"Requested GDB/pwndbg core enrichment is unavailable; recorded PC/SP mappings remain derived from PT_LOAD bytes.".into()});}
    let debugger_diagnostics=debugger.get("diagnostics").ok().cloned().unwrap_or_else(||jobj(vec![("stdout",jstr("")),("stderr",jstr("")),("truncated",jbool(false))]));
    let result=jobj(vec![("artifact",jobj(vec![("path",jstr(&path)),("sha256",jstr(&digest)),("bytes",jnum(bytes.len() as u64))])),("format",jstr("elf-core")),("architecture",jstr(arch)),
        ("target_execution",jstr("not-performed")),("live_process_identity",jstr("unknown")),("segments",Arr(segments)),("notes",Arr(notes)),("note_padding",Arr(note_padding)),("threads",Arr(threads)),("signals",Arr(signals)),
        ("debugger",debugger.clone()),("note_interpretation_completeness",jstr("unknown")),
        ("decoder_diagnostics",jobj(vec![("stdout",jstr("")),("stderr",jstr("")),("truncated",jbool(false))])),("diagnostics",debugger_diagnostics),
        ("limitations",Arr(limitations.iter().cloned().map(Str).collect()))]);
    let mut param_fields=vec![("path",jstr(&path)),("include_debugger_context",jbool(include_debugger))];
    if fields(args)?.contains_key("pwntools_timeout_ms"){param_fields.push(("pwntools_timeout_ms",jnum(_timeout)));}
    if let Some(limits)=fields(args)?.get("producer_limits"){param_fields.push(("producer_limits",limits.clone()));}
    let confidence=if debugger.get("status").and_then(Json::text).ok()==Some("available"){"derived"}else{"observed"};
    let evidence_arch=if arch.starts_with("aarch64"){"arm64"}else{"x86_64"};
    Ok(kernel_module::framed_evidence(
        "inspect_recorded_crash",&path,&digest,"elf",Some(evidence_arch),
        "rea-recorded-crash","REA recorded crash parser",jstr("1"),
        "rea.analysis",confidence,jobj(param_fields),result,limitations,
        vec![jobj(vec![("kind",jstr("artifact-path")),("path",jstr(&path))])],
    ))
}
