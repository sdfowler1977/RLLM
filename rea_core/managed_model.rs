//! ECMA-335 tables, heaps, signatures, members, and managed/native boundaries.
//! Counts, names, tokens, and CIL come from the file bytes. Nothing is loaded or executed.
use super::Json;
use Json::*;
use std::collections::BTreeMap;

const REPRESENTATION_DEFAULT: usize = 64 * 1024 * 1024;
const RESIDENT_BUDGET: u64 = 16 * 1024 * 1024 * 1024;
const EVIDENCE_QUOTA: usize = 16 * 1024 * 1024;
const TABLE_COUNT: usize = 45;
const NEST_CAP: usize = 64;
const DEFAULT_ANALYSIS_MS: u64 = 600_000;
const SIG_BUDGET: &str = "signature expansion exceeds the representation budget";
const WALK_STOP: &str = "metadata walk stopped before this signature was fully decoded";
const PARALLEL_ROW_MIN: u32 = 64;
const STRING_SLOTS: usize = 8;

const TABLE_NAMES: [&str; TABLE_COUNT] = [
    "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef", "ParamPtr", "Param",
    "InterfaceImpl", "MemberRef", "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity", "ClassLayout",
    "FieldLayout", "StandAloneSig", "EventMap", "EventPtr", "Event", "PropertyMap", "PropertyPtr", "Property",
    "MethodSemantics", "MethodImpl", "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA", "ENCLog", "ENCMap",
    "Assembly", "AssemblyProcessor", "AssemblyOS", "AssemblyRef", "AssemblyRefProcessor", "AssemblyRefOS",
    "File", "ExportedType", "ManifestResource", "NestedClass", "GenericParam", "MethodSpec", "GenericParamConstraint",
];

pub fn call(tool: &str, args: &Json) -> std::result::Result<Json, String> {
    match tool {
        "compare_managed_members" => compare_members(args),
        "verify_managed_native_boundaries" => verify_boundaries(args),
        "import_managed_reconstruction" => {
            if !managed_reconstruction_complete(args) {
                return Err(crate::evidence_bundle::admission::schema_rejected(
                    "import_managed_reconstruction",
                    "The arguments for MCP tool import_managed_reconstruction do not match its advertised input schema.",
                    managed_reconstruction_issues(),
                ));
            }
            import_reconstruction(args)
        }
        "project_managed_application_graph" => {
            if !managed_graph_complete(args) {
                return Err(crate::evidence_bundle::admission::schema_rejected(
                    "project_managed_application_graph",
                    "The arguments for MCP tool project_managed_application_graph do not match its advertised input schema. Invalid input",
                    managed_graph_issues(),
                ));
            }
            project_graph(args)
        }
        _ => Err(format!("managed_model does not implement {tool}")),
    }
}

fn managed_reconstruction_complete(args: &Json) -> bool {
    let Ok(map) = as_obj(args) else {
        return false;
    };
    let Some(decompiler) = field(map, "decompiler").and_then(|value| as_obj(value).ok()) else {
        return false;
    };
    if !matches!(field(decompiler, "name"), Some(Str(_))) {
        return false;
    }
    let Some(family) = field(decompiler, "family").and_then(text_of) else {
        return false;
    };
    if !matches!(family, "ilspy" | "dnspy" | "dnlib" | "mono-cecil" | "other") {
        return false;
    }
    let Some(Arr(methods)) = field(map, "methods") else {
        return false;
    };
    let Some(first) = methods.first() else {
        return false;
    };
    let Ok(method) = as_obj(first) else {
        return false;
    };
    for key in ["token", "signature_sha256", "normalized_il_sha256"] {
        if !matches!(field(method, key), Some(Str(_))) {
            return false;
        }
    }
    matches!(field(method, "reconstruction"), Some(Obj(_)))
}

fn managed_reconstruction_issues() -> Vec<Json> {
    use crate::evidence_bundle::admission::{idx, issue, key, text_path};
    let missing_string = "Invalid input: expected string, received undefined";
    let missing_object = "Invalid input: expected object, received undefined";
    vec![
        issue(text_path(&["decompiler", "name"]), "missing_argument", Some(missing_string), Some(s("string")), None),
        issue(
            text_path(&["decompiler", "family"]),
            "invalid_value",
            Some("Invalid option: expected one of \"ilspy\"|\"dnspy\"|\"dnlib\"|\"mono-cecil\"|\"other\""),
            Some(Arr(vec![s("ilspy"), s("dnspy"), s("dnlib"), s("mono-cecil"), s("other")])),
            None,
        ),
        issue(vec![key("methods"), idx(0), key("token")], "missing_argument", Some(missing_string), Some(s("string")), None),
        issue(vec![key("methods"), idx(0), key("signature_sha256")], "missing_argument", Some(missing_string), Some(s("string")), None),
        issue(vec![key("methods"), idx(0), key("normalized_il_sha256")], "missing_argument", Some(missing_string), Some(s("string")), None),
        issue(vec![key("methods"), idx(0), key("reconstruction")], "missing_argument", Some(missing_object), Some(s("object")), None),
    ]
}

fn managed_graph_complete(args: &Json) -> bool {
    let Ok(map) = as_obj(args) else {
        return false;
    };
    for key in ["managed_artifact", "managed_members", "managed_native_boundaries"] {
        if field(map, key).is_none() {
            return false;
        }
    }
    true
}

fn managed_graph_issues() -> Vec<Json> {
    use crate::evidence_bundle::admission::{issue, text_path};
    vec![
        issue(text_path(&["managed_artifact"]), "missing_argument", None, Some(s("nonoptional")), None),
        issue(text_path(&["managed_members"]), "missing_argument", None, Some(s("nonoptional")), None),
        issue(text_path(&["managed_native_boundaries"]), "missing_argument", None, Some(s("nonoptional")), None),
    ]
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn s(v: &str) -> Json { Str(v.to_string()) }
fn n(v: impl Into<u64>) -> Json { Num(v.into().to_string()) }
fn ni(v: i64) -> Json { Num(v.to_string()) }
fn b(v: bool) -> Json { Bool(v) }
fn arr(v: Vec<Json>) -> Json { Arr(v) }
fn map_obj(map: BTreeMap<String, Json>) -> Json { Obj(map.into()) }

fn as_obj(value: &Json) -> std::result::Result<&BTreeMap<String, Json>, String> {
    match value {
        Obj(map) => Ok(map),
        _ => Err("Expected object".into()),
    }
}
fn field<'a>(map: &'a BTreeMap<String, Json>, key: &str) -> Option<&'a Json> { map.get(key) }
fn text_of(value: &Json) -> Option<&str> { match value { Str(s) => Some(s), _ => None } }
fn num_of(value: &Json) -> Option<i64> {
    match value {
        Num(raw) | Str(raw) => raw.parse().ok(),
        _ => None,
    }
}

fn sha256_hex(data: &[u8]) -> String { hex_bytes(&Sha256::hash(data)) }
fn sha1_hex(data: &[u8]) -> String { hex_bytes(&Sha1::hash(data)) }
fn hex_bytes(data: &[u8]) -> String { data.iter().map(|b| format!("{b:02x}")).collect() }
fn token(table: u32, row: u32) -> String { format!("0x{:08x}", table.wrapping_mul(0x0100_0000).wrapping_add(row)) }
fn hex4(v: u16) -> String { format!("0x{v:04x}") }

struct Sha256 { h: [u32; 8], buf: [u8; 64], len: usize, bits: u64 }
impl Sha256 {
    fn hash(data: &[u8]) -> [u8; 32] {
        let mut s = Self { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], buf: [0; 64], len: 0, bits: 0 };
        s.update(data);
        s.finish()
    }
    fn update(&mut self, mut data: &[u8]) {
        self.bits = self.bits.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.len > 0 {
            let n = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
            if self.len == 64 { let b = self.buf; self.block(&b); self.len = 0; }
        }
        while data.len() >= 64 { self.block(&data[..64]); data = &data[64..]; }
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
    }
    fn finish(mut self) -> [u8; 32] {
        let mut block = [0u8; 64];
        block[..self.len].copy_from_slice(&self.buf[..self.len]);
        block[self.len] = 0x80;
        if self.len >= 56 { self.block(&block); block = [0; 64]; }
        block[56..].copy_from_slice(&self.bits.to_be_bytes());
        self.block(&block);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes()); }
        out
    }
    fn block(&mut self, block: &[u8]) {
        const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let mut a=self.h[0]; let mut b=self.h[1]; let mut c=self.h[2]; let mut d=self.h[3];
        let mut e=self.h[4]; let mut f=self.h[5]; let mut g=self.h[6]; let mut h=self.h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        self.h[0]=self.h[0].wrapping_add(a); self.h[1]=self.h[1].wrapping_add(b); self.h[2]=self.h[2].wrapping_add(c); self.h[3]=self.h[3].wrapping_add(d);
        self.h[4]=self.h[4].wrapping_add(e); self.h[5]=self.h[5].wrapping_add(f); self.h[6]=self.h[6].wrapping_add(g); self.h[7]=self.h[7].wrapping_add(h);
    }
}
struct Sha1 { h: [u32; 5], buf: [u8; 64], len: usize, bits: u64 }
impl Sha1 {
    fn hash(data: &[u8]) -> [u8; 20] {
        let mut s = Self { h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], buf: [0; 64], len: 0, bits: 0 };
        s.bits = (data.len() as u64).wrapping_mul(8);
        let mut data = data;
        while data.len() >= 64 { s.block(&data[..64]); data = &data[64..]; }
        let mut block = [0u8; 64];
        block[..data.len()].copy_from_slice(data);
        block[data.len()] = 0x80;
        if data.len() >= 56 { s.block(&block); block = [0; 64]; }
        block[56..].copy_from_slice(&s.bits.to_be_bytes());
        s.block(&block);
        let mut out = [0u8; 20];
        for (i, w) in s.h.iter().enumerate() { out[i*4..i*4+4].copy_from_slice(&w.to_be_bytes()); }
        out
    }
    fn block(&mut self, block: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]); }
        for i in 16..80 { w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1); }
        let mut a=self.h[0]; let mut b=self.h[1]; let mut c=self.h[2]; let mut d=self.h[3]; let mut e=self.h[4];
        for i in 0..80 {
            let (f, k) = match i { 0..=19 => ((b & c) | (!b & d), 0x5A827999), 20..=39 => (b ^ c ^ d, 0x6ED9EBA1), 40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC), _ => (b ^ c ^ d, 0xCA62C1D6) };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e=d; d=c; c=b.rotate_left(30); b=a; a=t;
        }
        self.h[0]=self.h[0].wrapping_add(a); self.h[1]=self.h[1].wrapping_add(b); self.h[2]=self.h[2].wrapping_add(c); self.h[3]=self.h[3].wrapping_add(d); self.h[4]=self.h[4].wrapping_add(e);
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> { b.get(at..at+2).map(|s| u16::from_le_bytes([s[0], s[1]])) }
fn u32_at(b: &[u8], at: usize) -> Option<u32> { b.get(at..at+4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])) }
fn u64_at(b: &[u8], at: usize) -> Option<u64> { b.get(at..at+8).map(|s| u64::from_le_bytes(s.try_into().unwrap())) }
fn align4(v: usize) -> usize { v.saturating_add(3) & !3 }

struct Section { va: u32, vsize: u32, raw: u32, raw_size: u32 }
struct Cli {
    header_offset: usize, header_size: u32, major: u16, minor: u16, flags: u32, entry: u32,
    meta_rva: u32, meta_size: u32, res_rva: u32, res_size: u32, sn_rva: u32, sn_size: u32,
    native_rva: u32, native_size: u32, ready: bool,
}
struct Heap { offset: usize, size: usize }
struct Table { rows: u32, row_size: usize, offset: usize }
struct Meta {
    version: String, streams: Vec<String>, strings: Heap, guid: Heap, blob: Option<Heap>, user: Option<Heap>,
    string_ix: usize, guid_ix: usize, blob_ix: usize, tables: Vec<Option<Table>>, counts: [u32; TABLE_COUNT],
}
#[derive(Clone)]
struct Issue { code: &'static str, scope: String, offset: Option<usize>, detail: String, limit: bool }
struct Image {
    bytes: Vec<u8>, sha: String, path: String, machine: u16, architecture: String, optional: String,
    section_count: u16, characteristics: u16, sections: Vec<Section>, cli: Option<Cli>, meta: Option<Meta>,
    issues: Vec<Issue>, pe_ok: bool, rep_cap: usize,
}

fn issue(code: &'static str, scope: &str, offset: Option<usize>, detail: &str) -> Issue {
    Issue { code, scope: scope.into(), offset, detail: detail.into(), limit: false }
}

fn resource_dir(image: &Image) -> Option<(usize, u32)> {
    let cli = image.cli.as_ref()?;
    if cli.res_rva == 0 || cli.res_size == 0 { return None; }
    rva_off(&image.bytes, &image.sections, cli.res_rva, cli.res_size).ok().map(|off| (off, cli.res_size))
}
fn mapped_section(bytes: &[u8], sections: &[Section], rva: u32, size: u32) -> std::result::Result<(usize, usize), String> {
    let end = (rva as u64).saturating_add(size as u64);
    let mut hits = Vec::new();
    for (i, section) in sections.iter().enumerate() {
        if section.vsize == 0 { continue; }
        let s0 = section.va as u64;
        let s1 = s0.saturating_add(section.vsize as u64);
        let overlaps = if size == 0 { (rva as u64) >= s0 && (rva as u64) < s1 } else { (rva as u64) < s1 && end > s0 };
        if overlaps { hits.push(i); }
    }
    let selected = hits.iter().copied().find(|&i| {
        let section = &sections[i];
        let within = rva.wrapping_sub(section.va);
        within <= section.vsize && size <= section.vsize.saturating_sub(within)
    });
    let Some(i) = selected else { return Err("RVA is not covered by one section".into()); };
    if hits.len() > 1 { return Err("RVA range has ambiguous overlapping sections".into()); }
    let section = &sections[i];
    let within = rva - section.va;
    if within > section.raw_size || size > section.raw_size - within { return Err("RVA is not file-backed".into()); }
    let off = (section.raw as usize).checked_add(within as usize).ok_or("RVA leaves the file")?;
    let span = (size as usize).checked_add(off).ok_or("RVA leaves the file")?;
    if span > bytes.len() { return Err("RVA leaves the file".into()); }
    Ok((off, i))
}
fn rva_off(bytes: &[u8], sections: &[Section], rva: u32, size: u32) -> std::result::Result<usize, String> {
    mapped_section(bytes, sections, rva, size).map(|(off, _)| off)
}
fn section_remaining(section: &Section, off: usize, file_len: usize) -> usize {
    let in_file = file_len.saturating_sub(off);
    let start = section.raw as usize;
    let end = start.saturating_add(section.raw_size as usize);
    let in_section = if off >= start && off < end { end.saturating_sub(off) } else { 0 };
    in_file.min(in_section)
}

fn machine_name(machine: u16) -> Option<&'static str> {
    match machine { 0x014c => Some("x86"), 0x8664 => Some("x86_64"), 0x01c0 | 0x01c4 => Some("arm"), 0xaa64 => Some("arm64"), _ => None }
}

fn read_pe(bytes: &[u8]) -> std::result::Result<(u16, String, String, u16, u16, Vec<Section>, Option<Cli>, Vec<Issue>), String> {
    let mut issues = Vec::new();
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" { return Err("not a PE image".into()); }
    let pe_at = u32_at(bytes, 0x3c).ok_or("PE offset missing")? as usize;
    if pe_at.saturating_add(24) > bytes.len() || &bytes[pe_at..pe_at+4] != b"PE\0\0" { return Err("PE signature missing".into()); }
    let coff = pe_at + 4;
    let machine = u16_at(bytes, coff).unwrap_or(0);
    let sections_n = u16_at(bytes, coff + 2).unwrap_or(0);
    let opt_size = u16_at(bytes, coff + 16).unwrap_or(0) as usize;
    let characteristics = u16_at(bytes, coff + 18).unwrap_or(0);
    let architecture = machine_name(machine).unwrap_or("x86").to_string();
    if machine_name(machine).is_none() { issues.push(issue("invalid-directory", "pe.machine", Some(coff), &format!("Unsupported PE machine 0x{machine:04x}"))); }
    if sections_n == 0 { return Err("PE section count must be positive".into()); }
    let opt = coff + 20;
    if opt.saturating_add(opt_size) > bytes.len() || opt_size < 96 { return Err("PE optional header is truncated".into()); }
    let magic = u16_at(bytes, opt).unwrap_or(0);
    let (optional, dir_count_at, dir_at) = match magic {
        0x10b => ("pe32", 92usize, 96usize),
        0x20b => ("pe32-plus", 108usize, 112usize),
        _ => return Err("PE optional header magic is unsupported".into()),
    };
    let dir_count_end = dir_count_at.saturating_add(4);
    let dir_count_ok = opt_size >= dir_count_end;
    let dir_count = if dir_count_ok { u32_at(bytes, opt + dir_count_at).unwrap_or(0) } else { 0 };
    if !dir_count_ok {
        issues.push(issue("invalid-directory", "pe.optional-header", Some(opt.saturating_add(dir_count_at)), "PE NumberOfRvaAndSizes lies outside SizeOfOptionalHeader"));
    }
    let available_dirs = opt_size.saturating_sub(dir_at) / 8;
    if dir_count_ok && (dir_count as usize) > available_dirs {
        issues.push(issue("invalid-directory", "pe.optional-header", Some(opt.saturating_add(dir_at)), "PE data-directory entries extend past SizeOfOptionalHeader"));
    }
    let mut cli = None;
    let usable = (dir_count as usize).min(available_dirs);
    if usable >= 15 {
        if let Some(slot) = opt.checked_add(dir_at).and_then(|base| base.checked_add(14 * 8)) {
            let inside = slot.checked_add(8).map(|end| end <= opt.saturating_add(opt_size)).unwrap_or(false);
            if inside {
                let rva = u32_at(bytes, slot).unwrap_or(0);
                let size = u32_at(bytes, slot + 4).unwrap_or(0);
                if rva != 0 || size != 0 { cli = Some((rva, size)); }
            }
        }
    }
    let table = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..sections_n as usize {
        let at = table + i * 40;
        if at + 40 > bytes.len() { return Err("PE section table is truncated".into()); }
        sections.push(Section { vsize: u32_at(bytes, at+8).unwrap_or(0), va: u32_at(bytes, at+12).unwrap_or(0), raw_size: u32_at(bytes, at+16).unwrap_or(0), raw: u32_at(bytes, at+20).unwrap_or(0) });
    }
    let cli = if let Some((rva, size)) = cli {
        match read_cli(bytes, &sections, rva, size) {
            Ok(cli) => Some(cli),
            Err(detail) => { issues.push(issue("invalid-cli-header", "cli.header", None, &detail)); None }
        }
    } else { None };
    if machine_name(machine).is_none() { return Err(issues.first().map(|i| i.detail.clone()).unwrap_or_else(|| "Unsupported PE machine".into())); }
    Ok((machine, architecture, optional.into(), sections_n, characteristics, sections, cli, issues))
}

fn read_cli(bytes: &[u8], sections: &[Section], rva: u32, size: u32) -> std::result::Result<Cli, String> {
    let prefix = rva_off(bytes, sections, rva, 16).map_err(|e| format!("CLI header {e}"))?;
    let header_size = u32_at(bytes, prefix).ok_or("CLI header truncated")?;
    if header_size < 72 || header_size > size { return Err("CLI header size is outside its data directory".into()); }
    let off = rva_off(bytes, sections, rva, header_size).map_err(|e| format!("CLI header {e}"))?;
    let meta_rva = u32_at(bytes, off+8).unwrap_or(0);
    let meta_size = u32_at(bytes, off+12).unwrap_or(0);
    if meta_rva == 0 || meta_size == 0 { return Err("CLI metadata directory is absent".into()); }
    let native_rva = u32_at(bytes, off+64).unwrap_or(0);
    let native_size = u32_at(bytes, off+68).unwrap_or(0);
    let mut ready = false;
    if native_rva != 0 && native_size >= 4 {
        if let Ok(native_off) = rva_off(bytes, sections, native_rva, 4) { ready = u32_at(bytes, native_off) == Some(0x0052_5452); }
    }
    Ok(Cli {
        header_offset: off, header_size, major: u16_at(bytes, off+4).unwrap_or(0), minor: u16_at(bytes, off+6).unwrap_or(0),
        flags: u32_at(bytes, off+16).unwrap_or(0), entry: u32_at(bytes, off+20).unwrap_or(0), meta_rva, meta_size,
        res_rva: u32_at(bytes, off+24).unwrap_or(0), res_size: u32_at(bytes, off+28).unwrap_or(0),
        sn_rva: u32_at(bytes, off+32).unwrap_or(0), sn_size: u32_at(bytes, off+36).unwrap_or(0),
        native_rva, native_size, ready,
    })
}

fn coded_width(bits: u32, tables: &[Option<usize>], counts: &[u32; TABLE_COUNT]) -> usize {
    let mut max = 0u32;
    for table in tables.iter().flatten() { max = max.max(counts[*table]); }
    if max < (1u32 << (16 - bits)) { 2 } else { 4 }
}
fn index_width(counts: &[u32; TABLE_COUNT], tables: &[usize]) -> usize {
    let max = tables.iter().map(|t| counts[*t]).max().unwrap_or(0);
    if max < 0x1_0000 { 2 } else { 4 }
}

fn row_size(table: usize, counts: &[u32; TABLE_COUNT], string_ix: usize, guid_ix: usize, blob_ix: usize) -> usize {
    let t = |i: usize| index_width(counts, &[i]);
    let c = |bits: u32, tables: &[Option<usize>]| coded_width(bits, tables, counts);
    let tdref = [Some(2), Some(1), Some(27)];
    let res = [Some(0), Some(26), Some(35), Some(1)];
    let hasc = [Some(4), Some(8), Some(23)];
    let hca = [Some(6), Some(4), Some(1), Some(2), Some(8), Some(9), Some(10), Some(0), Some(14), Some(23), Some(20), Some(17), Some(26), Some(27), Some(32), Some(35), Some(38), Some(39), Some(40), Some(42), Some(44), Some(43)];
    let cat = [None, None, Some(6), Some(10)];
    let hfm = [Some(4), Some(8)];
    let hds = [Some(2), Some(6), Some(32)];
    let mrp = [Some(2), Some(1), Some(26), Some(6), Some(27)];
    let hs = [Some(20), Some(23)];
    let mdr = [Some(6), Some(10)];
    let mf = [Some(4), Some(6)];
    let impls = [Some(38), Some(35), Some(39)];
    let tom = [Some(2), Some(6)];
    match table {
        0 => 2 + string_ix + guid_ix * 3,
        1 => c(2, &res) + string_ix * 2,
        2 => 4 + string_ix * 2 + c(2, &tdref) + t(4).max(t(3)) + t(6).max(t(5)),
        3 => t(4),
        4 => 2 + string_ix + blob_ix,
        5 => t(6),
        6 => 8 + string_ix + blob_ix + t(8).max(t(7)),
        7 => t(8),
        8 => 4 + string_ix,
        9 => t(2) + c(2, &tdref),
        10 => c(3, &mrp) + string_ix + blob_ix,
        11 => 2 + c(2, &hasc) + blob_ix,
        12 => c(5, &hca) + c(3, &cat) + blob_ix,
        13 => c(1, &hfm) + blob_ix,
        14 => 2 + c(2, &hds) + blob_ix,
        15 => 6 + t(2),
        16 => 4 + t(4),
        17 => blob_ix,
        18 => t(2) + t(20).max(t(19)),
        19 => t(20),
        20 => 2 + string_ix + c(2, &tdref),
        21 => t(2) + t(23).max(t(22)),
        22 => t(23),
        23 => 2 + string_ix + blob_ix,
        24 => 2 + t(6) + c(1, &hs),
        25 => t(2) + c(1, &mdr) * 2,
        26 => string_ix,
        27 => blob_ix,
        28 => 2 + c(1, &mf) + string_ix + t(26),
        29 => 4 + t(4),
        30 => 8,
        31 => 4,
        32 => 16 + blob_ix + string_ix * 2,
        33 => 4,
        34 => 12,
        35 => 12 + blob_ix * 2 + string_ix * 2,
        36 => 4 + t(35),
        37 => 12 + t(35),
        38 => 4 + string_ix + blob_ix,
        39 => 8 + string_ix * 2 + c(2, &impls),
        40 => 8 + string_ix + c(2, &impls),
        41 => t(2) * 2,
        42 => 4 + c(1, &tom) + string_ix,
        43 => c(1, &mdr) + blob_ix,
        44 => t(42) + c(2, &tdref),
        _ => 0,
    }
}

fn read_meta(bytes: &[u8], sections: &[Section], cli: &Cli) -> std::result::Result<Meta, Issue> {
    let root = rva_off(bytes, sections, cli.meta_rva, cli.meta_size).map_err(|d| issue("invalid-metadata-root", "metadata.root", None, &d))?;
    let end = root.checked_add(cli.meta_size as usize).ok_or_else(|| issue("invalid-metadata-root", "metadata.root", Some(root), "CLI metadata root leaves the file"))?;
    if end > bytes.len() || u32_at(bytes, root) != Some(0x424A_5342) { return Err(issue("invalid-metadata-root", "metadata.signature", Some(root), "CLI metadata signature is not BSJB")); }
    let version_len = u32_at(bytes, root+12).unwrap_or(0) as usize;
    if root + 16 + version_len > end { return Err(issue("invalid-metadata-root", "metadata.version", Some(root+16), "Metadata version leaves the metadata root")); }
    let version_bytes = &bytes[root+16..root+16+version_len];
    let zero = version_bytes.iter().position(|b| *b == 0).unwrap_or(version_bytes.len());
    let version = String::from_utf8(version_bytes[..zero].to_vec()).map_err(|_| issue("invalid-metadata-root", "metadata.version", Some(root+16), "Metadata version is not valid UTF-8"))?;
    let mut cursor = align4(16 + version_len);
    if root + cursor + 4 > end { return Err(issue("invalid-metadata-root", "metadata.stream-count", Some(root+cursor), "Metadata stream count is truncated")); }
    let stream_count = u16_at(bytes, root + cursor + 2).unwrap_or(0) as usize;
    if stream_count == 0 || stream_count > 64 { return Err(issue("invalid-metadata-root", "metadata.stream-count", Some(root+cursor), "Metadata stream count is outside 1..=64")); }
    cursor += 4;
    let mut streams = Vec::new();
    let mut placed = Vec::new();
    for _ in 0..stream_count {
        if root + cursor + 8 > end { return Err(issue("invalid-stream", "metadata.stream", Some(root+cursor), "Metadata stream header is truncated")); }
        let off = u32_at(bytes, root+cursor).unwrap_or(0) as usize;
        let size = u32_at(bytes, root+cursor+4).unwrap_or(0) as usize;
        cursor += 8;
        let name_at = root + cursor;
        let mut end_name = name_at;
        let limit = (name_at + 32).min(end);
        while end_name < limit && bytes[end_name] != 0 { end_name += 1; }
        if end_name == limit { return Err(issue("invalid-stream", "metadata.stream-name", Some(name_at), "Metadata stream name is missing a terminator")); }
        let name = std::str::from_utf8(&bytes[name_at..end_name]).map_err(|_| issue("invalid-stream", "metadata.stream-name", Some(name_at), "Metadata stream name is not UTF-8"))?;
        if !name.bytes().all(|c| (0x20..=0x7e).contains(&c)) { return Err(issue("invalid-stream", "metadata.stream-name", Some(name_at), "Metadata stream name is not printable ASCII")); }
        streams.push(name.to_string());
        placed.push((name.to_string(), off, size, name_at));
        cursor = align4(cursor + (end_name - name_at) + 1);
    }
    let find = |name: &str| placed.iter().find(|(n, _, _, _)| n == name).map(|(_, o, s, h)| (*o, *s, *h));
    let strings = find("#Strings").ok_or_else(|| issue("missing-stream", "metadata.#Strings", None, "Required metadata stream #Strings is absent"))?;
    let guid = find("#GUID").ok_or_else(|| issue("missing-stream", "metadata.#GUID", None, "Required metadata stream #GUID is absent"))?;
    let tables_stream = find("#~").or_else(|| find("#-")).ok_or_else(|| issue("missing-stream", "metadata.tables", None, "Required metadata tables stream is absent"))?;
    let blob_stream = find("#Blob");
    let user_stream = find("#US");
    for (label, item) in [("#Strings", Some(strings)), ("#GUID", Some(guid)), ("#~", Some(tables_stream)), ("#Blob", blob_stream), ("#US", user_stream)] {
        let Some(item) = item else { continue };
        let within_root = item.0.saturating_add(item.1) <= cli.meta_size as usize;
        let file_end = root.saturating_add(item.0).saturating_add(item.1);
        if !within_root || file_end > bytes.len() {
            return Err(issue("invalid-stream", label, Some(root.saturating_add(item.2)), "A metadata stream leaves the metadata root"));
        }
    }
    let table_at = root + tables_stream.0;
    if tables_stream.1 < 24 { return Err(issue("invalid-tables", "metadata.tables", Some(table_at), "Metadata tables header is truncated")); }
    let heap_bits = bytes[table_at + 6];
    let string_ix = if heap_bits & 1 == 0 { 2 } else { 4 };
    let guid_ix = if heap_bits & 2 == 0 { 2 } else { 4 };
    let blob_ix = if heap_bits & 4 == 0 { 2 } else { 4 };
    let valid = u64_at(bytes, table_at + 8).unwrap_or(0);
    if valid >> TABLE_COUNT != 0 { return Err(issue("unsupported-metadata", "metadata.tables", Some(table_at+8), "Metadata valid mask names a table this reader does not size")); }
    let mut counts = [0u32; TABLE_COUNT];
    let mut cursor_t = 24usize;
    for index in 0..TABLE_COUNT {
        if valid & (1u64 << index) == 0 { continue; }
        if cursor_t + 4 > tables_stream.1 { return Err(issue("invalid-tables", "metadata.table-row-count", Some(table_at+cursor_t), "Metadata table row count is truncated")); }
        counts[index] = u32_at(bytes, table_at + cursor_t).unwrap_or(0);
        cursor_t += 4;
    }
    if heap_bits & 0x40 != 0 {
        if cursor_t + 4 > tables_stream.1 { return Err(issue("invalid-metadata-root", "metadata.tables-extra-data", Some(table_at+cursor_t), "Metadata tables extra-data word is truncated")); }
        cursor_t += 4;
    }
    let mut tables = Vec::with_capacity(TABLE_COUNT);
    for index in 0..TABLE_COUNT {
        if valid & (1u64 << index) == 0 { tables.push(None); continue; }
        let row_size = row_size(index, &counts, string_ix, guid_ix, blob_ix);
        let bytes_len = (counts[index] as usize).saturating_mul(row_size);
        if cursor_t.saturating_add(bytes_len) > tables_stream.1 { return Err(issue("invalid-tables", "metadata.table-data", Some(table_at+cursor_t), &format!("Metadata table {} leaves the tables stream", TABLE_NAMES[index]))); }
        tables.push(Some(Table { rows: counts[index], row_size, offset: table_at + cursor_t }));
        cursor_t += bytes_len;
    }
    let heap = |item: (usize, usize, usize)| Heap { offset: root + item.0, size: item.1 };
    Ok(Meta {
        version, streams, strings: heap(strings), guid: heap(guid),
        blob: blob_stream.map(heap), user: user_stream.map(heap),
        string_ix, guid_ix, blob_ix, tables, counts,
    })
}

fn read_index(bytes: &[u8], at: usize, width: usize) -> Option<u32> {
    if width == 2 { u16_at(bytes, at).map(|v| v as u32) } else { u32_at(bytes, at) }
}
fn row_at(meta: &Meta, table: usize, row: u32) -> Option<usize> {
    let info = meta.tables.get(table)?.as_ref()?;
    if row == 0 || row > info.rows { return None; }
    let stride = (row as usize - 1).checked_mul(info.row_size)?;
    info.offset.checked_add(stride)
}
fn coded_tables(name: &str) -> (u32, Vec<Option<usize>>) {
    match name {
        "TypeDefOrRef" => (2, vec![Some(2), Some(1), Some(27)]),
        "ResolutionScope" => (2, vec![Some(0), Some(26), Some(35), Some(1)]),
        "HasConstant" => (2, vec![Some(4), Some(8), Some(23)]),
        "HasCustomAttribute" => (5, vec![Some(6), Some(4), Some(1), Some(2), Some(8), Some(9), Some(10), Some(0), Some(14), Some(23), Some(20), Some(17), Some(26), Some(27), Some(32), Some(35), Some(38), Some(39), Some(40), Some(42), Some(44), Some(43)]),
        "CustomAttributeType" => (3, vec![None, None, Some(6), Some(10)]),
        "MemberRefParent" => (3, vec![Some(2), Some(1), Some(26), Some(6), Some(27)]),
        "MemberForwarded" => (1, vec![Some(4), Some(6)]),
        "Implementation" => (2, vec![Some(38), Some(35), Some(39)]),
        "MethodDefOrRef" => (1, vec![Some(6), Some(10)]),
        "TypeOrMethodDef" => (1, vec![Some(2), Some(6)]),
        _ => (0, vec![]),
    }
}
enum Coded { Null, Valid { table: usize, row: u32, token: String }, Invalid(String) }
fn decode_coded(raw: u32, name: &str, counts: &[u32; TABLE_COUNT]) -> Coded {
    if raw == 0 { return Coded::Null; }
    let (bits, tables) = coded_tables(name);
    let tag = raw & ((1u32 << bits) - 1);
    let row = raw >> bits;
    let Some(slot) = tables.get(tag as usize) else { return Coded::Invalid(format!("coded index tag {tag} is not defined")); };
    let Some(table) = *slot else { return Coded::Invalid(format!("coded index tag {tag} is not defined")); };
    if row == 0 { return Coded::Invalid(format!("coded index selects row zero in table {table}")); }
    let count = counts[table];
    if row > count { return Coded::Invalid(format!("coded index selects row {row} in table {table}, which has {count} rows")); }
    Coded::Valid { table, row, token: token(table as u32, row) }
}

fn heap_view<'a>(bytes: &'a [u8], meta: &Meta, index: u32) -> std::result::Result<&'a str, String> {
    if index == 0 { return Ok(""); }
    if (index as usize) >= meta.strings.size { return Err("string index leaves #Strings".into()); }
    let start = meta.strings.offset.checked_add(index as usize).ok_or("string index leaves #Strings")?;
    let limit = meta.strings.offset.checked_add(meta.strings.size).ok_or("string heap leaves the file")?;
    if start >= bytes.len() || start > limit { return Err("string index leaves #Strings".into()); }
    let mut end = start;
    while end < limit && end < bytes.len() && bytes[end] != 0 { end += 1; }
    if end == limit || end >= bytes.len() { return Err("string is missing a terminator".into()); }
    std::str::from_utf8(&bytes[start..end]).map_err(|_| "string is not UTF-8".into())
}
fn heap_string(bytes: &[u8], meta: &Meta, index: u32) -> std::result::Result<String, String> {
    heap_view(bytes, meta, index).map(|text| text.to_string())
}
fn string_cost(bytes: &[u8], meta: &Meta, index: u32, room: usize) -> usize {
    if index == 0 { return 0; }
    if (index as usize) >= meta.strings.size { return 0; }
    let Some(start) = meta.strings.offset.checked_add(index as usize) else { return 0; };
    let Some(limit) = meta.strings.offset.checked_add(meta.strings.size) else { return 0; };
    if start >= bytes.len() || start > limit { return 0; }
    let mut end = start;
    let mut seen = 0usize;
    let max_chars = room / STRING_SLOTS;
    while end < limit && end < bytes.len() && bytes[end] != 0 {
        if seen > max_chars { return room.saturating_add(1).max(1); }
        end += 1;
        seen += 1;
    }
    if end == limit || end >= bytes.len() { return 0; }
    seen.saturating_mul(STRING_SLOTS)
}
fn heap_guid(bytes: &[u8], meta: &Meta, index: u32) -> std::result::Result<Option<String>, String> {
    if index == 0 { return Ok(None); }
    let rel = (index as usize - 1).saturating_mul(16);
    if rel.saturating_add(16) > meta.guid.size { return Err("GUID index leaves #GUID".into()); }
    let at = meta.guid.offset.checked_add(rel).ok_or("GUID index leaves #GUID")?;
    if at.checked_add(16).map(|end| end > bytes.len()).unwrap_or(true) { return Err("GUID index leaves #GUID".into()); }
    let p1 = u32_at(bytes, at).unwrap_or(0);
    let p2 = u16_at(bytes, at+4).unwrap_or(0);
    let p3 = u16_at(bytes, at+6).unwrap_or(0);
    Ok(Some(format!("{p1:08x}-{p2:04x}-{p3:04x}-{:02x}{:02x}-{}", bytes[at+8], bytes[at+9], hex_bytes(&bytes[at+10..at+16]))))
}
fn compressed(bytes: &[u8], at: usize) -> std::result::Result<(u32, usize), String> {
    let b0 = *bytes.get(at).ok_or("truncated compressed integer")?;
    if b0 & 0x80 == 0 { return Ok((b0 as u32, 1)); }
    if b0 & 0xc0 == 0x80 {
        let b1 = *bytes.get(at+1).ok_or("truncated compressed integer")?;
        return Ok(((((b0 & 0x3f) as u32) << 8) | b1 as u32, 2));
    }
    if b0 & 0xe0 == 0xc0 {
        if at + 4 > bytes.len() { return Err("truncated compressed integer".into()); }
        let v = u32::from_be_bytes([bytes[at], bytes[at+1], bytes[at+2], bytes[at+3]]) & 0x1fff_ffff;
        return Ok((v, 4));
    }
    Err("reserved compressed integer".into())
}
fn heap_blob<'a>(bytes: &'a [u8], meta: &Meta, index: u32) -> std::result::Result<&'a [u8], String> {
    if index == 0 { return Ok(&[]); }
    let Some(blob) = &meta.blob else { return Err("#Blob is absent".into()); };
    if (index as usize) >= blob.size { return Err("blob index leaves #Blob".into()); }
    let at = blob.offset.saturating_add(index as usize);
    let (len, width) = compressed(bytes, at)?;
    let start = at.saturating_add(width);
    let end = start.saturating_add(len as usize);
    let heap_end = blob.offset.saturating_add(blob.size);
    if start > heap_end || end > heap_end || end > bytes.len() { return Err("blob length leaves #Blob".into()); }
    bytes.get(start..end).ok_or_else(|| "blob length leaves #Blob".into())
}
fn copy_prepaid(bytes: &[u8], meta: &Meta, index: u32, issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>, unresolved: Option<(&mut Vec<Json>, &str, &str, &str)>) -> String {
    match heap_view(bytes, meta, index) {
        Ok(text) => text.to_string(),
        Err(detail) => {
            issues.push(issue("invalid-string", scope, offset, &detail));
            if let Some((unresolved, kind, column, token_text)) = unresolved {
                unresolved.push(obj(vec![("column", s(column)), ("detail", s(&detail)), ("kind", s(kind)), ("name_index", n(index as u64)), ("token", s(token_text))]));
            }
            String::new()
        }
    }
}
fn noted_string(bytes: &[u8], meta: &Meta, index: u32, issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>, accounted: &mut usize, cap: usize) -> String {
    let cost = string_cost(bytes, meta, index, cap.saturating_sub(*accounted));
    if cost > 0 && !charge_row(accounted, cost, cap, issues) { return String::new(); }
    copy_prepaid(bytes, meta, index, issues, scope, offset, None)
}
fn noted_guid(bytes: &[u8], meta: &Meta, index: u32, issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>) -> Option<String> {
    match heap_guid(bytes, meta, index) {
        Ok(value) => value,
        Err(detail) => { issues.push(issue("invalid-guid", scope, offset, &detail)); None }
    }
}
fn noted_blob<'a>(bytes: &'a [u8], meta: &Meta, index: u32, issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>) -> &'a [u8] {
    match heap_blob(bytes, meta, index) {
        Ok(blob) => blob,
        Err(detail) => { issues.push(issue("invalid-blob", scope, offset, &detail)); &[] }
    }
}

#[derive(Clone)]
struct Named { namespace: String, name: String, full: String, display: String, digest: Vec<u8> }
fn frame_name(namespace: &str, name: &str, parent: Option<&Named>) -> Named {
    let mut bytes = Vec::new();
    if let Some(parent) = parent { bytes.push(1); bytes.extend_from_slice(&parent.digest); } else { bytes.push(0); }
    bytes.extend_from_slice(namespace.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(name.as_bytes());
    let hash = Sha256::hash(&bytes);
    let own = if namespace.is_empty() { name.to_string() } else { format!("{namespace}.{name}") };
    let display = if let Some(parent) = parent { format!("{}/{}", parent.display, own) } else { own.clone() };
    let full = if namespace.is_empty() { name.to_string() } else { format!("{namespace}.{name}") };
    Named { namespace: namespace.into(), name: name.into(), full, display, digest: hash.to_vec() }
}
fn name_type_refs(raw: &[(String, String, Option<u32>, bool)], complete: bool, accounted: &mut usize, cap: usize, issues: &mut Vec<Issue>, deadline: std::time::Instant) -> (Vec<Option<Named>>, Vec<(usize, &'static str)>) {
    fn walk(index: usize, raw: &[(String, String, Option<u32>, bool)], memo: &mut [Option<Option<Named>>], visiting: &mut [bool], depth: usize, faults: &mut Vec<(usize, &'static str)>, complete: bool) -> Option<Named> {
        if let Some(done) = &memo[index] { return done.clone(); }
        if visiting[index] {
            faults.push((index, "TypeRef ResolutionScope cycle is not a nested type"));
            memo[index] = Some(None);
            return None;
        }
        if depth > 64 {
            faults.push((index, "TypeRef nesting exceeds 64 enclosing types"));
            memo[index] = Some(None);
            return None;
        }
        visiting[index] = true;
        let (namespace, name, enclosing, valid) = &raw[index];
        let named = if !valid { None } else if let Some(parent) = enclosing {
            let parent_index = *parent as usize;
            if parent_index == 0 || parent_index > raw.len() {
                if complete || parent_index == 0 { faults.push((index, "TypeRef ResolutionScope TypeRef row is outside the loaded table")); }
                None
            } else {
                match walk(parent_index - 1, raw, memo, visiting, depth + 1, faults, complete) {
                    Some(parent) => Some(frame_name(namespace, name, Some(&parent))),
                    None => {
                        if !faults.iter().any(|(at, _)| *at == index || *at + 1 == parent_index) {
                            faults.push((index, "TypeRef enclosing type did not resolve"));
                        }
                        None
                    }
                }
            }
        } else { Some(frame_name(namespace, name, None)) };
        visiting[index] = false;
        memo[index] = Some(named.clone());
        named
    }
    let n = raw.len();
    if n > 0 {
        let elem = std::mem::size_of::<Option<Option<Named>>>().saturating_add(1);
        let bytes = n.saturating_mul(elem);
        let covered = n.saturating_mul(128);
        if bytes > covered && !charge_row(accounted, bytes - covered, cap, issues) {
            return (Vec::new(), Vec::new());
        }
        let mut memo = Vec::new();
        let mut visiting = Vec::new();
        if memo.try_reserve_exact(n).is_err() || visiting.try_reserve_exact(n).is_err() {
            let _ = charge_row(accounted, cap.saturating_add(1), cap, issues);
            return (Vec::new(), Vec::new());
        }
        memo.resize(n, None);
        visiting.resize(n, false);
        let mut faults = Vec::new();
        for index in 0..n {
            if index % 64 == 0 && deadline_reached(deadline, issues) { break; }
            let _ = walk(index, raw, &mut memo, &mut visiting, 1, &mut faults, complete);
        }
        return (memo.into_iter().map(|item| item.unwrap_or(None)).collect(), faults);
    }
    (Vec::new(), Vec::new())
}

struct TypeRow { token: String, row_offset: usize, namespace: String, name: String, full: String, display: String, digest: Vec<u8>, flags: u32, extends: Option<String>, enclosing: Option<String>, field_first: Option<u32>, field_last: Option<u32>, field_count: u32, method_first: Option<u32>, method_last: Option<u32>, method_count: u32 }
struct Sig { raw_len: usize, raw_sha: String, resolved_sha: Option<String>, kind: String, status: String, convention: Option<String>, generic: Option<u32>, params: Option<u32>, ret: Option<String>, param_types: Vec<String>, field_type: Option<String>, issue: Option<String> }
struct FieldRow { token: String, row_offset: usize, declaring_token: Option<String>, declaring: Option<String>, name: String, flags: u16, signature: Sig, constant: Option<Json> }
struct Body { status: String, format: String, rva: u32, file_offset: Option<usize>, max_stack: Option<u32>, init_locals: Option<bool>, local_tok: Option<String>, local_sig: Option<Json>, il_size: u32, il_sha: Option<String>, norm_sha: Option<String>, count: u32, decoded: u32, truncated: u32, opcodes: BTreeMap<String, u32>, anchors: Vec<Json>, regions: Vec<Json>, issue: Option<String>, calls: Vec<Json>, fields: Vec<Json>, strings: Vec<(u32, u32, String)>, string_issues: Vec<String> }
struct MethodRow { token: String, row_offset: usize, declaring_token: Option<String>, declaring: Option<String>, name: String, rva: u32, impl_flags: u16, flags: u16, signature: Sig, body: Body, code_type: String, managed_kind: String, pinvoke: bool, internal: bool }
struct RefRow { token: String, row_offset: usize, parent_token: Option<String>, parent_name: Option<String>, name: String, signature: Sig, identity: Option<String> }

fn list_range(start: u32, next: u32, total: u32) -> std::result::Result<(Option<u32>, Option<u32>, u32), String> {
    let sentinel = total.saturating_add(1);
    if start == 0 || start > sentinel {
        return Err(format!("index {start} is outside 1..={sentinel}"));
    }
    if next == 0 || next > sentinel {
        return Err(format!("following index {next} is outside 1..={sentinel}"));
    }
    if next < start {
        return Err(format!("index {start} is greater than the following index {next}"));
    }
    if start == next { return Ok((None, None, 0)); }
    Ok((Some(start), Some(next - 1), next - start))
}

fn representation_cap(snapshot_len: usize, requested: usize) -> usize {
    let resident = usize::try_from(RESIDENT_BUDGET).unwrap_or(usize::MAX);
    requested.min(resident.saturating_sub(snapshot_len))
}

fn default_deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_ANALYSIS_MS)
}

fn deadline_reached(deadline: std::time::Instant, issues: &mut Vec<Issue>) -> bool {
    if std::time::Instant::now() < deadline { return false; }
    if !issues.iter().any(|item| item.scope == "metadata.deadline") {
        let mut item = issue("resource-limit", "metadata.deadline", None, "Metadata walk reached the analysis deadline; later rows were not emitted");
        item.limit = true;
        issues.push(item);
    }
    true
}

struct SigBudget<'a> {
    accounted: &'a mut usize,
    cap: usize,
    issues: &'a mut Vec<Issue>,
    deadline: std::time::Instant,
}
impl SigBudget<'_> {
    fn note_limit(&mut self) {
        if !self.issues.iter().any(|item| item.limit) {
            let mut item = issue("resource-limit", "metadata.representation", None, "Metadata representation budget was reached; later rows were not emitted");
            item.limit = true;
            self.issues.push(item);
        }
    }
    fn room_for(&mut self, bytes: usize) -> bool {
        if bytes <= self.cap.saturating_sub(*self.accounted) { return true; }
        self.note_limit();
        false
    }
    fn charge(&mut self, cost: usize) -> bool {
        if !charge_row(self.accounted, cost.max(1), self.cap, self.issues) {
            self.note_limit();
            return false;
        }
        true
    }
    fn expired(&mut self) -> bool { deadline_reached(self.deadline, self.issues) }
}

fn convention_name(first: u8) -> String {
    let base = match first & 0x0f { 0 => "default", 1 => "c", 2 => "stdcall", 3 => "thiscall", 4 => "fastcall", 5 => "vararg", 6 => "field", 9 => "unmanaged", n => return format!("unknown:{n}") };
    let mut flags = Vec::new();
    if first & 0x20 != 0 { flags.push("has-this"); }
    if first & 0x40 != 0 { flags.push("explicit-this"); }
    if first & 0x10 != 0 { flags.push("generic"); }
    if flags.is_empty() { base.into() } else { format!("{base} {}", flags.join(" ")) }
}

struct Operand { offset: usize, next: usize, digest: Option<Vec<u8>> }
fn render_type(blob: &[u8], at: usize, meta: &Meta, bytes: &[u8], types: &[TypeRow], refs: &[Option<Named>], position: &str, budget: &mut SigBudget) -> std::result::Result<(String, usize, Vec<Operand>, bool), String> {
    render_type_depth(blob, at, meta, bytes, types, refs, position, 0, budget)
}
fn render_type_depth(blob: &[u8], at: usize, meta: &Meta, bytes: &[u8], types: &[TypeRow], refs: &[Option<Named>], position: &str, depth: usize, budget: &mut SigBudget) -> std::result::Result<(String, usize, Vec<Operand>, bool), String> {
    if budget.expired() { return Err(WALK_STOP.into()); }
    if depth > NEST_CAP { return Err(format!("signature nesting exceeds {NEST_CAP}")); }
    let kind = *blob.get(at).ok_or("truncated type signature")?;
    let named = matches!(kind, 0x11 | 0x12 | 0x13 | 0x15 | 0x1e | 0x1f | 0x20);
    if kind == 0x1f || kind == 0x20 {
        let mut mods = Vec::new();
        let mut mod_ops = Vec::new();
        let mut cursor = at;
        let mut text_len = 0usize;
        while blob.get(cursor).copied() == Some(0x1f) || blob.get(cursor).copied() == Some(0x20) {
            if budget.expired() { return Err(WALK_STOP.into()); }
            let which = if blob[cursor] == 0x1f { "modreq" } else { "modopt" };
            let (value, width) = compressed(blob, cursor + 1)?;
            let (text, digest) = coded_type_text(value, meta, bytes, types, refs);
            let piece = format!("{which}:{value}{text}");
            text_len = text_len.saturating_add(piece.len().saturating_add(1));
            if !budget.room_for(text_len) { return Err(SIG_BUDGET.into()); }
            mods.push(piece);
            mod_ops.push(Operand { offset: cursor + 1, next: cursor.saturating_add(1).saturating_add(width), digest });
            cursor = cursor.saturating_add(1).saturating_add(width);
        }
        let (inner, next, mut ops, inner_named) = render_type_depth(blob, cursor, meta, bytes, types, refs, position, depth + 1, budget)?;
        let rendered = format!("{inner} {}", mods.join(" "));
        if !budget.room_for(rendered.len()) { return Err(SIG_BUDGET.into()); }
        let mut all = mod_ops;
        all.append(&mut ops);
        return Ok((rendered, next, all, named || inner_named));
    }
    if matches!(kind, 0x0f | 0x10 | 0x1d) {
        if kind == 0x10 && !matches!(position, "return" | "parameter" | "local" | "field") { return Err(format!("element type 0x{kind:x} is not valid in a {position} position")); }
        let suffix = if kind == 0x0f { "*" } else if kind == 0x10 { "&" } else { "[]" };
        let next_pos = if kind == 0x0f { "pointee" } else { "type" };
        let (inner, next, ops, inner_named) = render_type_depth(blob, at + 1, meta, bytes, types, refs, next_pos, depth + 1, budget)?;
        return Ok((format!("{inner}{suffix}"), next, ops, inner_named));
    }
    if let Some(name) = element_name(kind) {
        if kind == 0x01 && !matches!(position, "return" | "pointee") { return Err("element type 0x1 is not valid in this position".into()); }
        return Ok((name.into(), at + 1, Vec::new(), false));
    }
    if kind == 0x11 || kind == 0x12 {
        let (value, width) = compressed(blob, at + 1)?;
        let (suffix, digest) = coded_type_text(value, meta, bytes, types, refs);
        let word = if kind == 0x11 { "valuetype" } else { "class" };
        let mut ops = Vec::new();
        ops.push(Operand { offset: at + 1, next: at + 1 + width, digest: digest.clone() });
        return Ok((format!("{word}:{value}{suffix}"), at + 1 + width, ops, true));
    }
    if kind == 0x13 || kind == 0x1e {
        let (value, width) = compressed(blob, at + 1)?;
        let word = if kind == 0x1e { "mvar" } else { "var" };
        return Ok((format!("{word}:{value}"), at + 1 + width, Vec::new(), true));
    }
    if kind == 0x15 {
        let generic = *blob.get(at + 1).ok_or("truncated generic instantiation")?;
        if generic != 0x11 && generic != 0x12 { return Err("generic instantiation does not name a class or value type".into()); }
        let (value, width) = compressed(blob, at + 2)?;
        let (suffix, digest) = coded_type_text(value, meta, bytes, types, refs);
        let (count, count_width) = compressed(blob, at + 2 + width)?;
        if count == 0 { return Err("generic instantiation has no type arguments".into()); }
        if (count as usize) > blob.len().saturating_sub(at) { return Err("generic instantiation leaves the signature".into()); }
        if !budget.room_for(count as usize) { return Err(SIG_BUDGET.into()); }
        let mut cursor = at + 2 + width + count_width;
        let mut args = Vec::new();
        let mut ops = vec![Operand { offset: at + 2, next: at + 2 + width, digest }];
        let mut inner_named = false;
        let mut built = 0usize;
        for _ in 0..count {
            if budget.expired() { return Err(WALK_STOP.into()); }
            let (arg, next, mut more, arg_named) = render_type_depth(blob, cursor, meta, bytes, types, refs, "type", depth + 1, budget)?;
            built = built.saturating_add(arg.len().saturating_add(1));
            if !budget.room_for(built) { return Err(SIG_BUDGET.into()); }
            args.push(arg);
            ops.append(&mut more);
            inner_named |= arg_named;
            cursor = next;
        }
        let word = if generic == 0x11 { "valuetype" } else { "class" };
        return Ok((format!("{word}:{value}{suffix}<{}>", args.join(",")), cursor, ops, true || inner_named));
    }
    if kind == 0x14 {
        let (elem, next, ops, inner_named) = render_type_depth(blob, at + 1, meta, bytes, types, refs, "type", depth + 1, budget)?;
        let (shape, after) = array_shape(blob, next, budget)?;
        return Ok((format!("{elem}{shape}"), after, ops, inner_named));
    }
    if kind == 0x16 { return Ok(("typedbyref".into(), at + 1, Vec::new(), false)); }
    if kind == 0x1b { return render_fnptr(blob, at + 1, meta, bytes, types, refs, depth + 1, budget); }
    Err(format!("unsupported element type 0x{kind:x}"))
}
fn render_fnptr(blob: &[u8], at: usize, meta: &Meta, bytes: &[u8], types: &[TypeRow], refs: &[Option<Named>], depth: usize, budget: &mut SigBudget) -> std::result::Result<(String, usize, Vec<Operand>, bool), String> {
    if depth > NEST_CAP { return Err(format!("signature nesting exceeds {NEST_CAP}")); }
    let first = *blob.get(at).ok_or("truncated function pointer signature")?;
    let base = first & 0x0f;
    if !matches!(base, 0x00 | 0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x09) || (first & 0x40 != 0 && first & 0x20 == 0) {
        return Err(format!("unsupported function pointer calling convention 0x{first:x}"));
    }
    let mut cursor = at + 1;
    if first & 0x10 != 0 {
        let (_count, width) = compressed(blob, cursor)?;
        cursor += width;
    }
    let (params, width) = compressed(blob, cursor)?;
    cursor += width;
    if (params as usize) > blob.len().saturating_sub(cursor) { return Err("function pointer parameter count leaves the signature".into()); }
    if !budget.room_for(params as usize) { return Err(SIG_BUDGET.into()); }
    let (ret, next, mut ops, mut named) = render_type_depth(blob, cursor, meta, bytes, types, refs, "return", depth, budget)?;
    cursor = next;
    let mut param_types = Vec::new();
    let vararg = base == 0x05;
    let mut sentinel = false;
    let mut built = ret.len();
    for _ in 0..params {
        if budget.expired() { return Err(WALK_STOP.into()); }
        if blob.get(cursor) == Some(&0x41) && vararg {
            if sentinel { return Err("VARARG function pointer has an invalid sentinel position".into()); }
            sentinel = true;
            cursor += 1;
        }
        let (ty, next, mut more, arg_named) = render_type_depth(blob, cursor, meta, bytes, types, refs, "parameter", depth, budget)?;
        built = built.saturating_add(ty.len().saturating_add(1));
        if !budget.room_for(built) { return Err(SIG_BUDGET.into()); }
        param_types.push(ty);
        ops.append(&mut more);
        named |= arg_named;
        cursor = next;
    }
    Ok((format!("fnptr {} ({}) -> {ret}", convention_name(first), param_types.join(", ")), cursor, ops, named))
}
fn element_name(kind: u8) -> Option<&'static str> {
    Some(match kind { 0x01 => "void", 0x02 => "bool", 0x03 => "char", 0x04 => "i1", 0x05 => "u1", 0x06 => "i2", 0x07 => "u2", 0x08 => "i4", 0x09 => "u4", 0x0a => "i8", 0x0b => "u8", 0x0c => "r4", 0x0d => "r8", 0x0e => "string", 0x18 => "native-int", 0x19 => "native-uint", 0x1c => "object", _ => return None })
}
fn coded_type_text(raw: u32, meta: &Meta, _bytes: &[u8], types: &[TypeRow], refs: &[Option<Named>]) -> (String, Option<Vec<u8>>) {
    match decode_coded(raw, "TypeDefOrRef", &meta.counts) {
        Coded::Valid { table: 2, row, .. } => types.get(row as usize - 1).map(|t| (format!(" ({})", t.display), Some(t.digest.clone()))).unwrap_or((String::new(), None)),
        Coded::Valid { table: 1, row, .. } => refs.get(row as usize - 1).and_then(|t| t.as_ref()).map(|t| (format!(" ({})", t.display), Some(t.digest.clone()))).unwrap_or((String::new(), None)),
        _ => (String::new(), None),
    }
}
fn array_shape(blob: &[u8], at: usize, budget: &mut SigBudget) -> std::result::Result<(String, usize), String> {
    let (rank, w1) = compressed(blob, at)?;
    if rank == 0 || rank > 32 { return Err("array rank is unsupported".into()); }
    let (sizes_n, w2) = compressed(blob, at + w1)?;
    if (sizes_n as usize) > blob.len().saturating_sub(at) { return Err("array sizes leave the signature".into()); }
    if !budget.room_for(sizes_n as usize) { return Err(SIG_BUDGET.into()); }
    let mut cursor = at + w1 + w2;
    let mut sizes = Vec::new();
    for _ in 0..sizes_n {
        if budget.expired() { return Err(WALK_STOP.into()); }
        let (v, w) = compressed(blob, cursor)?;
        sizes.push(v);
        cursor += w;
    }
    let (bounds_n, w3) = compressed(blob, cursor)?;
    if (bounds_n as usize) > blob.len().saturating_sub(cursor) { return Err("array bounds leave the signature".into()); }
    if !budget.room_for(bounds_n as usize) { return Err(SIG_BUDGET.into()); }
    cursor += w3;
    let mut bounds = Vec::new();
    for _ in 0..bounds_n {
        if budget.expired() { return Err(WALK_STOP.into()); }
        let (v, w) = compressed(blob, cursor)?;
        let width_bits = if w == 1 { 6 } else if w == 2 { 13 } else { 28 };
        let mag = v / 2;
        let signed = if v % 2 == 0 { mag as i64 } else { (mag as i64).saturating_sub(1i64 << width_bits) };
        bounds.push(signed);
        cursor += w;
    }
    let mut dims = Vec::new();
    for i in 0..rank as usize {
        let size = sizes.get(i).copied();
        let lower = bounds.get(i).copied();
        dims.push(match (lower, size) {
            (Some(l), None) => format!("{l}..."),
            (Some(l), Some(s)) => format!("{l}...{}", (l as i64).saturating_add(s as i64).saturating_sub(1)),
            (None, Some(s)) => s.to_string(),
            (None, None) => if rank == 1 { "...".into() } else { String::new() },
        });
    }
    let shape = format!("[{}]", dims.join(","));
    if !budget.room_for(shape.len()) { return Err(SIG_BUDGET.into()); }
    Ok((shape, cursor))
}

fn resolved_sha(blob: &[u8], operands: &[Operand]) -> Option<String> {
    let mut out = Vec::new();
    let mut copied = 0usize;
    for op in operands {
        let digest = op.digest.as_ref()?;
        if op.offset < copied || op.next > blob.len() { return None; }
        out.extend_from_slice(&blob[copied..op.offset]);
        out.push(0xff);
        out.extend_from_slice(digest);
        copied = op.next;
    }
    out.extend_from_slice(&blob[copied..]);
    Some(sha256_hex(&out))
}

fn sig_failure(detail: &str) -> &'static str {
    if detail == SIG_BUDGET || detail == WALK_STOP { "partial" }
    else if detail.starts_with("unsupported") { "unsupported" }
    else { "malformed" }
}
fn decode_sig(blob: &[u8], meta: &Meta, bytes: &[u8], types: &[TypeRow], refs: &[Option<Named>], budget: &mut SigBudget) -> Sig {
    let raw_sha = sha256_hex(blob);
    let fail = |kind: &str, status: &str, issue: String| Sig { raw_len: blob.len(), raw_sha: raw_sha.clone(), resolved_sha: None, kind: kind.into(), status: status.into(), convention: None, generic: None, params: None, ret: None, param_types: Vec::new(), field_type: None, issue: Some(issue) };
    let partial_method = |convention: Option<String>, generic: Option<u32>, params: Option<u32>, ret: Option<String>, param_types: Vec<String>, detail: String| Sig {
        raw_len: blob.len(), raw_sha: raw_sha.clone(), resolved_sha: None, kind: "method".into(), status: "partial".into(), convention, generic, params, ret, param_types, field_type: None, issue: Some(detail),
    };
    if blob.is_empty() { return fail("unknown", "malformed", "empty signature".into()); }
    let first = blob[0];
    if first == 0x06 {
        return match render_type(blob, 1, meta, bytes, types, refs, "field", budget) {
            Ok((field, next, ops, _)) => {
                let trailing = next != blob.len();
                if !budget.charge(field.len()) {
                    return fail("field", "partial", SIG_BUDGET.into());
                }
                Sig { raw_len: blob.len(), raw_sha: raw_sha.clone(), resolved_sha: if trailing { None } else { resolved_sha(blob, &ops) }, kind: "field".into(), status: if trailing { "partial" } else { "decoded" }.into(), convention: Some(convention_name(first)), generic: None, params: None, ret: None, param_types: Vec::new(), field_type: Some(field), issue: if trailing { Some("Trailing signature data".into()) } else { None } }
            }
            Err(e) => fail("field", sig_failure(&e), e),
        };
    }
    let allowed = matches!(first & 0x9f, 0x00 | 0x05 | 0x10);
    if !allowed || (first & 0x40 != 0 && first & 0x20 == 0) { return fail("unknown", "malformed", format!("calling convention 0x{first:x} does not head a member method signature")); }
    let mut cursor = 1usize;
    let generic = if first & 0x10 != 0 {
        match compressed(blob, cursor) { Ok((v, w)) => { cursor += w; Some(v) } Err(e) => return fail("method", "malformed", e) }
    } else { None };
    let params = match compressed(blob, cursor) { Ok((v, w)) => { cursor += w; v } Err(e) => return fail("method", "malformed", e) };
    if (params as usize) > blob.len().saturating_sub(cursor) { return fail("method", "malformed", "method parameter count leaves the signature".into()); }
    let convention = Some(convention_name(first));
    let (ret, next, mut ops, _) = match render_type(blob, cursor, meta, bytes, types, refs, "return", budget) {
        Ok(v) => v,
        Err(e) => return fail("method", sig_failure(&e), e),
    };
    if !budget.charge(ret.len()) {
        return partial_method(convention, generic, Some(params), None, Vec::new(), SIG_BUDGET.into());
    }
    cursor = next;
    let mut param_types = Vec::new();
    let vararg = first & 0x0f == 5;
    let mut sentinel = false;
    for _ in 0..params {
        if budget.expired() {
            return partial_method(convention, generic, Some(params), Some(ret), param_types, WALK_STOP.into());
        }
        if !budget.room_for(1) {
            return partial_method(convention.clone(), generic, Some(params), Some(ret.clone()), param_types, SIG_BUDGET.into());
        }
        if blob.get(cursor) == Some(&0x41) && vararg {
            if sentinel { return fail("method", "malformed", "VARARG signature has an invalid sentinel position".into()); }
            sentinel = true;
            cursor += 1;
        }
        match render_type(blob, cursor, meta, bytes, types, refs, "parameter", budget) {
            Ok((ty, next, mut more, _)) => {
                if !budget.charge(ty.len()) {
                    return partial_method(convention, generic, Some(params), Some(ret), param_types, SIG_BUDGET.into());
                }
                param_types.push(ty);
                ops.append(&mut more);
                cursor = next;
            }
            Err(e) => {
                let status = sig_failure(&e);
                if status == "partial" {
                    return partial_method(convention, generic, Some(params), Some(ret), param_types, e);
                }
                return fail("method", status, e);
            }
        }
    }
    let trailing = cursor != blob.len();
    Sig { raw_len: blob.len(), raw_sha, resolved_sha: if trailing { None } else { resolved_sha(blob, &ops) }, kind: "method".into(), status: if trailing { "partial" } else { "decoded" }.into(), convention, generic, params: Some(params), ret: Some(ret), param_types, field_type: None, issue: if trailing { Some("Trailing signature data".into()) } else { None } }
}

fn sig_json(sig: &Sig) -> Json {
    obj(vec![
        ("raw_length", n(sig.raw_len as u64)), ("raw_sha256", s(&sig.raw_sha)),
        ("resolved_sha256", sig.resolved_sha.as_deref().map(s).unwrap_or(Null)),
        ("kind", s(&sig.kind)), ("parse_status", s(&sig.status)),
        ("calling_convention", sig.convention.as_deref().map(s).unwrap_or(Null)),
        ("generic_parameter_count", sig.generic.map(|v| n(v as u64)).unwrap_or(Null)),
        ("parameter_count", sig.params.map(|v| n(v as u64)).unwrap_or(Null)),
        ("return_type", sig.ret.as_deref().map(s).unwrap_or(Null)),
        ("parameter_types", arr(sig.param_types.iter().map(|t| s(t)).collect())),
        ("field_type", sig.field_type.as_deref().map(s).unwrap_or(Null)),
        ("issue", sig.issue.as_deref().map(s).unwrap_or(Null)),
    ])
}

fn nominal_identity(name: &str, digest: Option<&[u8]>, sig: &Sig) -> Option<String> {
    if sig.status != "decoded" { return None; }
    let resolved = sig.resolved_sha.as_deref()?;
    let owner = digest?;
    let mut raw = Vec::new();
    raw.extend_from_slice(b"managed-member-nominal-v1\0");
    raw.extend_from_slice(owner);
    raw.extend(hex_decode(resolved)?);
    raw.extend_from_slice(name.as_bytes());
    Some(sha256_hex(&raw))
}
fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 { return None; }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i+2], 16).ok()).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op { None, ShortVar, Var, ShortI, I32, I64, R4, R8, ShortBr, Br, Switch, Method, Field, Ty, Str, Sig, Token }
fn opcode(code: u16) -> Option<(&'static str, Op)> {
    const T: &[(u16, &str, Op)] = &[
        (0x00,"nop",Op::None),(0x01,"break",Op::None),(0x02,"ldarg.0",Op::None),(0x03,"ldarg.1",Op::None),(0x04,"ldarg.2",Op::None),(0x05,"ldarg.3",Op::None),(0x06,"ldloc.0",Op::None),(0x07,"ldloc.1",Op::None),(0x08,"ldloc.2",Op::None),(0x09,"ldloc.3",Op::None),(0x0a,"stloc.0",Op::None),(0x0b,"stloc.1",Op::None),(0x0c,"stloc.2",Op::None),(0x0d,"stloc.3",Op::None),(0x0e,"ldarg.s",Op::ShortVar),(0x0f,"ldarga.s",Op::ShortVar),(0x10,"starg.s",Op::ShortVar),(0x11,"ldloc.s",Op::ShortVar),(0x12,"ldloca.s",Op::ShortVar),(0x13,"stloc.s",Op::ShortVar),(0x14,"ldnull",Op::None),(0x15,"ldc.i4.m1",Op::None),(0x16,"ldc.i4.0",Op::None),(0x17,"ldc.i4.1",Op::None),(0x18,"ldc.i4.2",Op::None),(0x19,"ldc.i4.3",Op::None),(0x1a,"ldc.i4.4",Op::None),(0x1b,"ldc.i4.5",Op::None),(0x1c,"ldc.i4.6",Op::None),(0x1d,"ldc.i4.7",Op::None),(0x1e,"ldc.i4.8",Op::None),(0x1f,"ldc.i4.s",Op::ShortI),(0x20,"ldc.i4",Op::I32),(0x21,"ldc.i8",Op::I64),(0x22,"ldc.r4",Op::R4),(0x23,"ldc.r8",Op::R8),(0x25,"dup",Op::None),(0x26,"pop",Op::None),(0x27,"jmp",Op::Method),(0x28,"call",Op::Method),(0x29,"calli",Op::Sig),(0x2a,"ret",Op::None),(0x2b,"br.s",Op::ShortBr),(0x2c,"brfalse.s",Op::ShortBr),(0x2d,"brtrue.s",Op::ShortBr),(0x2e,"beq.s",Op::ShortBr),(0x2f,"bge.s",Op::ShortBr),(0x30,"bgt.s",Op::ShortBr),(0x31,"ble.s",Op::ShortBr),(0x32,"blt.s",Op::ShortBr),(0x33,"bne.un.s",Op::ShortBr),(0x34,"bge.un.s",Op::ShortBr),(0x35,"bgt.un.s",Op::ShortBr),(0x36,"ble.un.s",Op::ShortBr),(0x37,"blt.un.s",Op::ShortBr),(0x38,"br",Op::Br),(0x39,"brfalse",Op::Br),(0x3a,"brtrue",Op::Br),(0x3b,"beq",Op::Br),(0x3c,"bge",Op::Br),(0x3d,"bgt",Op::Br),(0x3e,"ble",Op::Br),(0x3f,"blt",Op::Br),(0x40,"bne.un",Op::Br),(0x41,"bge.un",Op::Br),(0x42,"bgt.un",Op::Br),(0x43,"ble.un",Op::Br),(0x44,"blt.un",Op::Br),(0x45,"switch",Op::Switch),(0x46,"ldind.i1",Op::None),(0x47,"ldind.u1",Op::None),(0x48,"ldind.i2",Op::None),(0x49,"ldind.u2",Op::None),(0x4a,"ldind.i4",Op::None),(0x4b,"ldind.u4",Op::None),(0x4c,"ldind.i8",Op::None),(0x4d,"ldind.i",Op::None),(0x4e,"ldind.r4",Op::None),(0x4f,"ldind.r8",Op::None),(0x50,"ldind.ref",Op::None),(0x51,"stind.ref",Op::None),(0x52,"stind.i1",Op::None),(0x53,"stind.i2",Op::None),(0x54,"stind.i4",Op::None),(0x55,"stind.i8",Op::None),(0x56,"stind.r4",Op::None),(0x57,"stind.r8",Op::None),(0x58,"add",Op::None),(0x59,"sub",Op::None),(0x5a,"mul",Op::None),(0x5b,"div",Op::None),(0x5c,"div.un",Op::None),(0x5d,"rem",Op::None),(0x5e,"rem.un",Op::None),(0x5f,"and",Op::None),(0x60,"or",Op::None),(0x61,"xor",Op::None),(0x62,"shl",Op::None),(0x63,"shr",Op::None),(0x64,"shr.un",Op::None),(0x65,"neg",Op::None),(0x66,"not",Op::None),(0x67,"conv.i1",Op::None),(0x68,"conv.i2",Op::None),(0x69,"conv.i4",Op::None),(0x6a,"conv.i8",Op::None),(0x6b,"conv.r4",Op::None),(0x6c,"conv.r8",Op::None),(0x6d,"conv.u4",Op::None),(0x6e,"conv.u8",Op::None),(0x6f,"callvirt",Op::Method),(0x70,"cpobj",Op::Ty),(0x71,"ldobj",Op::Ty),(0x72,"ldstr",Op::Str),(0x73,"newobj",Op::Method),(0x74,"castclass",Op::Ty),(0x75,"isinst",Op::Ty),(0x76,"conv.r.un",Op::None),(0x79,"unbox",Op::Ty),(0x7a,"throw",Op::None),(0x7b,"ldfld",Op::Field),(0x7c,"ldflda",Op::Field),(0x7d,"stfld",Op::Field),(0x7e,"ldsfld",Op::Field),(0x7f,"ldsflda",Op::Field),(0x80,"stsfld",Op::Field),(0x81,"stobj",Op::Ty),(0x82,"conv.ovf.i1.un",Op::None),(0x83,"conv.ovf.i2.un",Op::None),(0x84,"conv.ovf.i4.un",Op::None),(0x85,"conv.ovf.i8.un",Op::None),(0x86,"conv.ovf.u1.un",Op::None),(0x87,"conv.ovf.u2.un",Op::None),(0x88,"conv.ovf.u4.un",Op::None),(0x89,"conv.ovf.u8.un",Op::None),(0x8a,"conv.ovf.i.un",Op::None),(0x8b,"conv.ovf.u.un",Op::None),(0x8c,"box",Op::Ty),(0x8d,"newarr",Op::Ty),(0x8e,"ldlen",Op::None),(0x8f,"ldelema",Op::Ty),(0x90,"ldelem.i1",Op::None),(0x91,"ldelem.u1",Op::None),(0x92,"ldelem.i2",Op::None),(0x93,"ldelem.u2",Op::None),(0x94,"ldelem.i4",Op::None),(0x95,"ldelem.u4",Op::None),(0x96,"ldelem.i8",Op::None),(0x97,"ldelem.i",Op::None),(0x98,"ldelem.r4",Op::None),(0x99,"ldelem.r8",Op::None),(0x9a,"ldelem.ref",Op::None),(0x9b,"stelem.i",Op::None),(0x9c,"stelem.i1",Op::None),(0x9d,"stelem.i2",Op::None),(0x9e,"stelem.i4",Op::None),(0x9f,"stelem.i8",Op::None),(0xa0,"stelem.r4",Op::None),(0xa1,"stelem.r8",Op::None),(0xa2,"stelem.ref",Op::None),(0xa3,"ldelem",Op::Ty),(0xa4,"stelem",Op::Ty),(0xa5,"unbox.any",Op::Ty),(0xb3,"conv.ovf.i1",Op::None),(0xb4,"conv.ovf.u1",Op::None),(0xb5,"conv.ovf.i2",Op::None),(0xb6,"conv.ovf.u2",Op::None),(0xb7,"conv.ovf.i4",Op::None),(0xb8,"conv.ovf.u4",Op::None),(0xb9,"conv.ovf.i8",Op::None),(0xba,"conv.ovf.u8",Op::None),(0xc2,"refanyval",Op::Ty),(0xc3,"ckfinite",Op::None),(0xc6,"mkrefany",Op::Ty),(0xd0,"ldtoken",Op::Token),(0xd1,"conv.u2",Op::None),(0xd2,"conv.u1",Op::None),(0xd3,"conv.i",Op::None),(0xd4,"conv.ovf.i",Op::None),(0xd5,"conv.ovf.u",Op::None),(0xd6,"add.ovf",Op::None),(0xd7,"add.ovf.un",Op::None),(0xd8,"mul.ovf",Op::None),(0xd9,"mul.ovf.un",Op::None),(0xda,"sub.ovf",Op::None),(0xdb,"sub.ovf.un",Op::None),(0xdc,"endfinally",Op::None),(0xdd,"leave",Op::Br),(0xde,"leave.s",Op::ShortBr),(0xdf,"stind.i",Op::None),(0xe0,"conv.u",Op::None),
        (0xfe00,"arglist",Op::None),(0xfe01,"ceq",Op::None),(0xfe02,"cgt",Op::None),(0xfe03,"cgt.un",Op::None),(0xfe04,"clt",Op::None),(0xfe05,"clt.un",Op::None),(0xfe06,"ldftn",Op::Method),(0xfe07,"ldvirtftn",Op::Method),(0xfe09,"ldarg",Op::Var),(0xfe0a,"ldarga",Op::Var),(0xfe0b,"starg",Op::Var),(0xfe0c,"ldloc",Op::Var),(0xfe0d,"ldloca",Op::Var),(0xfe0e,"stloc",Op::Var),(0xfe0f,"localloc",Op::None),(0xfe11,"endfilter",Op::None),(0xfe12,"unaligned.",Op::ShortI),(0xfe13,"volatile.",Op::None),(0xfe14,"tail.",Op::None),(0xfe15,"initobj",Op::Ty),(0xfe16,"constrained.",Op::Ty),(0xfe17,"cpblk",Op::None),(0xfe18,"initblk",Op::None),(0xfe19,"no.",Op::ShortI),(0xfe1a,"rethrow",Op::None),(0xfe1c,"sizeof",Op::Ty),(0xfe1d,"refanytype",Op::None),(0xfe1e,"readonly.",Op::None),
    ];
    T.iter().find(|row| row.0 == code).map(|row| (row.1, row.2))
}
fn token_kind(raw: u32, member_is_field: bool) -> &'static str {
    match raw >> 24 {
        0x06 | 0x2b => "method", 0x04 => "field", 0x70 => "string", 0x11 => "signature",
        0x0a => if member_is_field { "field" } else { "method" },
        0x01 | 0x02 | 0x1b => "type", _ => "token",
    }
}
fn float_text(v: f64) -> String {
    if v == 0.0 { return if v.is_sign_negative() { "-0".into() } else { "0".into() }; }
    if v.is_nan() { return "NaN".into(); }
    if v.is_infinite() { return if v.is_sign_negative() { "-Infinity".into() } else { "Infinity".into() }; }
    let text = format!("{v}");
    text
}

struct Insn { offset: usize, name: String, kind: String, operand: Option<String>, raw_token: Option<u32> }
fn insn_span(il: &[u8], offset: usize) -> Option<usize> {
    if offset >= il.len() { return None; }
    let first = il[offset];
    let mut cursor = offset + 1;
    let code = if first == 0xfe {
        let second = *il.get(cursor)?;
        cursor += 1;
        0xfe00 + second as u16
    } else { first as u16 };
    let (_, op) = opcode(code)?;
    let width = match op {
        Op::None => 0usize,
        Op::ShortVar | Op::ShortI | Op::ShortBr => 1,
        Op::Var => 2,
        Op::I32 | Op::R4 | Op::Br | Op::Method | Op::Field | Op::Ty | Op::Str | Op::Sig | Op::Token => 4,
        Op::I64 | Op::R8 => 8,
        Op::Switch => {
            let count = u32_at(il, cursor)?;
            let bytes = (count as usize).checked_mul(4)?.checked_add(4)?;
            return cursor.checked_add(bytes).filter(|end| *end <= il.len());
        }
    };
    cursor.checked_add(width).filter(|end| *end <= il.len())
}
fn count_unread(il: &[u8], start: usize, deadline: std::time::Instant) -> u32 {
    if start >= il.len() { return 0; }
    if std::time::Instant::now() >= deadline { return 1; }
    let mut scan = start;
    let mut truncated = 0u32;
    let mut steps = 0u32;
    while scan < il.len() {
        if steps == 32 {
            steps = 0;
            if std::time::Instant::now() >= deadline { return truncated.max(1); }
        }
        steps = steps.saturating_add(1);
        match insn_span(il, scan) {
            Some(next) if next > scan => { truncated = truncated.saturating_add(1); scan = next; }
            _ => { truncated = truncated.saturating_add(1); break; }
        }
    }
    truncated.max(1)
}
fn decode_il(il: &[u8], member_field: &dyn Fn(u32) -> bool, accounted: &mut usize, rep_cap: usize, issues: &mut Vec<Issue>, deadline: std::time::Instant) -> (Vec<Insn>, Option<String>, u32) {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < il.len() {
        if deadline_reached(deadline, issues) { return (out, None, count_unread(il, offset, deadline)); }
        let start = offset;
        let first = il[offset];
        offset += 1;
        let code = if first == 0xfe {
            if offset >= il.len() { return (out, Some(format!("Two-byte CIL opcode at IL offset {start} leaves method body")), 0); }
            let second = il[offset];
            offset += 1;
            0xfe00 + second as u16
        } else { first as u16 };
        let Some((name, op)) = opcode(code) else { return (out, Some(format!("Unsupported CIL opcode 0x{code:x} at IL offset {start}")), 0); };
        let fixed = match op {
            Op::None => Some(0), Op::ShortVar | Op::ShortI | Op::ShortBr => Some(1), Op::Var => Some(2),
            Op::I32 | Op::R4 | Op::Br | Op::Method | Op::Field | Op::Ty | Op::Str | Op::Sig | Op::Token => Some(4),
            Op::I64 | Op::R8 => Some(8), Op::Switch => None,
        };
        let (extent, operand, kind, raw_token) = if op == Op::Switch {
            if offset + 4 > il.len() { return (out, Some(format!("Instruction {name} at IL offset {start} leaves method body")), 0); }
            let count = u32_at(il, offset).unwrap_or(0);
            let Some(bytes) = (count as usize).checked_mul(4).and_then(|n| n.checked_add(4)) else { return (out, Some(format!("Instruction {name} at IL offset {start} leaves method body")), 0); };
            if offset.checked_add(bytes).map(|end| end > il.len()).unwrap_or(true) { return (out, Some(format!("Instruction {name} at IL offset {start} leaves method body")), 0); }
            (bytes, Some(count.to_string()), "switch".into(), None)
        } else {
            let width = fixed.unwrap_or(0);
            if width > il.len() - offset { return (out, Some(format!("Instruction {name} at IL offset {start} leaves method body")), 0); }
            let (kind, value, raw) = match op {
                Op::None => ("none".into(), None, None),
                Op::ShortVar => ("variable".into(), Some(il[offset].to_string()), None),
                Op::Var => ("variable".into(), Some(u16_at(il, offset).unwrap_or(0).to_string()), None),
                Op::ShortI => ("constant".into(), Some((il[offset] as i8).to_string()), None),
                Op::I32 => ("constant".into(), Some((u32_at(il, offset).unwrap_or(0) as i32).to_string()), None),
                Op::I64 => ("constant".into(), Some(i64::from_le_bytes(il[offset..offset+8].try_into().unwrap()).to_string()), None),
                Op::R4 => ("constant".into(), Some(float_text(f32::from_le_bytes(il[offset..offset+4].try_into().unwrap()) as f64)), None),
                Op::R8 => ("constant".into(), Some(float_text(f64::from_le_bytes(il[offset..offset+8].try_into().unwrap()))), None),
                Op::ShortBr => ("branch".into(), Some((offset as i64 + 1 + il[offset] as i8 as i64).to_string()), None),
                Op::Br => ("branch".into(), Some((offset as i64 + 4 + u32_at(il, offset).unwrap_or(0) as i32 as i64).to_string()), None),
                Op::Method | Op::Field | Op::Ty | Op::Str | Op::Sig | Op::Token => {
                    let raw = u32_at(il, offset).unwrap_or(0);
                    let field = member_field(raw);
                    let kind = match op { Op::Method => "method", Op::Field => "field", Op::Ty => "type", Op::Str => "string", Op::Sig => "signature", _ => token_kind(raw, field) };
                    (kind.into(), Some(token(raw >> 24, raw & 0x00ff_ffff)), Some(raw))
                }
                Op::Switch => unreachable!(),
            };
            (width, value, kind, raw)
        };
        let insn = Insn { offset: start, name: name.into(), kind, operand, raw_token };
        if !charge_row(accounted, 256, rep_cap, issues) { return (out, None, count_unread(il, start, deadline)); }
        out.push(insn);
        offset += extent;
    }
    (out, None, 0)
}

fn empty_body(rva: u32, status: &str, issue: Option<String>) -> Body {
    Body { status: status.into(), format: if status == "absent" { "none" } else { "unknown" }.into(), rva, file_offset: None, max_stack: None, init_locals: None, local_tok: None, local_sig: None, il_size: 0, il_sha: None, norm_sha: None, count: 0, decoded: 0, truncated: 0, opcodes: BTreeMap::new(), anchors: Vec::new(), regions: Vec::new(), issue, calls: Vec::new(), fields: Vec::new(), strings: Vec::new(), string_issues: Vec::new() }
}

fn user_string(bytes: &[u8], meta: &Meta, raw: u32) -> Option<(u32, u32, String)> {
    user_string_limited(bytes, meta, raw, usize::MAX).unwrap_or(None)
}
fn user_string_limited(bytes: &[u8], meta: &Meta, raw: u32, max_bytes: usize) -> std::result::Result<Option<(u32, u32, String)>, ()> {
    if raw >> 24 != 0x70 { return Ok(None); }
    let Some(heap) = meta.user.as_ref() else { return Ok(None); };
    let offset = (raw & 0x00ff_ffff) as usize;
    if offset >= heap.size { return Ok(None); }
    let Some(at) = heap.offset.checked_add(offset) else { return Ok(None); };
    let Ok((len, width)) = compressed(bytes, at) else { return Ok(None); };
    if len == 0 { return Ok(None); }
    let Some(start) = at.checked_add(width) else { return Ok(None); };
    let Some(end) = start.checked_add(len as usize) else { return Ok(None); };
    let Some(heap_end) = heap.offset.checked_add(heap.size) else { return Ok(None); };
    if start > heap_end || end > heap_end || end > bytes.len() || end == 0 { return Ok(None); }
    let Some(data) = bytes.get(start..end - 1) else { return Ok(None); };
    if data.len() % 2 != 0 { return Ok(None); }
    if data.len() > max_bytes { return Err(()); }
    let units: Vec<u16> = data.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Ok(Some((raw, at as u32, String::from_utf16_lossy(&units))))
}

fn read_body(bytes: &[u8], sections: &[Section], meta: &Meta, rva: u32, impl_flags: u16, flags: u16, member_field: &dyn Fn(u32) -> bool, types: &[TypeRow], refs: &[Option<Named>], accounted: &mut usize, rep_cap: usize, rep_issues: &mut Vec<Issue>, deadline: std::time::Instant) -> Body {
    if rva == 0 { return empty_body(0, "absent", None); }
    let code_type = match impl_flags & 3 { 0 => "il", 1 => "native", 2 => "optil", _ => "runtime" };
    let managed = if impl_flags & 4 == 0 { "managed" } else { "unmanaged" };
    let pinvoke = flags & 0x2000 != 0;
    let internal = impl_flags & 0x1000 != 0;
    if code_type != "il" || managed != "managed" || pinvoke || internal {
        return empty_body(rva, "partial", Some("CIL decoding is unavailable for native, runtime, InternalCall, unmanaged, or P/Invoke implementations".into()));
    }
    let Ok((off, section_index)) = mapped_section(bytes, sections, rva, 1) else { return empty_body(rva, "malformed", Some("Method body RVA is not file-backed".into())); };
    let available = section_remaining(&sections[section_index], off, bytes.len());
    let first = bytes[off];
    let (format, header, flags_h, max_stack, il_size, local_sig) = if first & 3 == 2 {
        ("tiny", 1usize, 0u16, 8u32, (first >> 2) as u32, 0u32)
    } else if first & 3 == 3 {
        if available < 12 { return empty_body(rva, "malformed", Some("Fat method body header is truncated".into())); }
        let flags_and = u16_at(bytes, off).unwrap_or(0);
        let dwords = (flags_and >> 12) as usize;
        if dwords < 3 { return empty_body(rva, "malformed", Some("Fat method body header is smaller than 12 bytes".into())); }
        let header = dwords * 4;
        if header > available { return empty_body(rva, "malformed", Some("Fat method body header leaves the section".into())); }
        ("fat", header, flags_and & 0x0fff, u16_at(bytes, off+2).unwrap_or(0) as u32, u32_at(bytes, off+4).unwrap_or(0), u32_at(bytes, off+8).unwrap_or(0))
    } else { return empty_body(rva, "malformed", Some("Unsupported method body header".into())); };
    let Some(total) = header.checked_add(il_size as usize) else { return empty_body(rva, "malformed", Some("Method body leaves file-backed section data".into())); };
    if total > available { return empty_body(rva, "malformed", Some("Method body leaves file-backed section data".into())); }
    let il_end = off.saturating_add(total);
    if il_end > bytes.len() { return empty_body(rva, "malformed", Some("Method body leaves file-backed section data".into())); }
    let il = &bytes[off+header..il_end];
    let (insns, issue, truncated_n) = decode_il(il, member_field, accounted, rep_cap, rep_issues, deadline);
    let mut opcodes = BTreeMap::new();
    let mut anchors = Vec::new();
    let mut tuples = Vec::new();
    let mut calls = Vec::new();
    let mut fields = Vec::new();
    let mut strings = Vec::new();
    let mut string_issues = Vec::new();
    let mut string_budget = false;
    for insn in &insns {
        *opcodes.entry(insn.name.clone()).or_insert(0) += 1;
        anchors.push(obj(vec![("il_offset", n(insn.offset as u64)), ("opcode", s(&insn.name)), ("operand_kind", s(&insn.kind)), ("operand", insn.operand.as_deref().map(s).unwrap_or(Null))]));
        tuples.push(arr(vec![s(&insn.name), s(&insn.kind), insn.operand.as_deref().map(s).unwrap_or(Null)]));
        if let Some(raw) = insn.raw_token {
            if matches!(insn.name.as_str(), "call" | "callvirt" | "newobj" | "jmp" | "ldftn" | "ldvirtftn") { calls.push(obj(vec![("offset", n(insn.offset as u64)), ("opcode", s(&insn.name)), ("token", s(&token(raw >> 24, raw & 0x00ff_ffff))), ("raw", n(raw as u64))])); }
            if matches!(insn.name.as_str(), "ldfld" | "ldflda" | "stfld" | "ldsfld" | "ldsflda" | "stsfld") { fields.push(obj(vec![("offset", n(insn.offset as u64)), ("opcode", s(&insn.name)), ("token", s(&token(raw >> 24, raw & 0x00ff_ffff))), ("raw", n(raw as u64))])); }
            if insn.name == "ldstr" {
                let room = rep_cap.saturating_sub(*accounted);
                match user_string_limited(bytes, meta, raw, room) {
                    Ok(Some(item)) => {
                        if charge_row(accounted, item.2.len().max(1), rep_cap, rep_issues) { strings.push(item); }
                        else { string_budget = true; }
                    }
                    Ok(None) => string_issues.push(format!("ldstr at IL offset {} token {} is not a readable user-string literal", insn.offset, token(raw >> 24, raw & 0x00ff_ffff))),
                    Err(()) => { string_budget = true; let _ = charge_row(accounted, room.saturating_add(1).max(1), rep_cap, rep_issues); }
                }
            }
        }
    }
    let norm = arr(tuples);
    let present_issue = issue.clone();
    let status = if present_issue.is_some() { "malformed" } else if truncated_n > 0 || string_budget { "partial" } else { "present" };
    let local_tok = if local_sig == 0 { None } else { Some(token(local_sig >> 24, local_sig & 0x00ff_ffff)) };
    let (local_sig_json, local_issue, local_failure) = {
        let mut budget = SigBudget { accounted, cap: rep_cap, issues: rep_issues, deadline };
        local_signature(bytes, meta, local_sig, types, refs, &mut budget)
    };
    let mut status = status;
    let mut issues = Vec::new();
    if let Some(text) = present_issue.clone() { issues.push(text); }
    if truncated_n > 0 { issues.push("CIL representation budget was reached; later instructions were not emitted".into()); }
    else if string_budget { issues.push("CIL representation budget was reached; a user-string literal was not emitted".into()); }
    if local_failure == Some("malformed") { status = "malformed"; if let Some(text) = local_issue.clone() { issues.push(text); } }
    else if local_failure == Some("partial") && status == "present" { status = "partial"; if let Some(text) = local_issue.clone() { issues.push(text); } }
    let starts: Vec<u32> = insns.iter().map(|insn| insn.offset as u32).collect();
    let (regions, region_issue) = if truncated_n > 0 || string_budget { (Vec::new(), None) } else if format == "fat" && flags_h & 8 != 0 {
        let remainder = available;
        let mut section_off = off.saturating_add(total);
        section_off = section_off.saturating_add(3) & !3;
        let method_end = off.saturating_add(remainder).min(bytes.len());
        parse_regions(bytes, section_off, method_end, il_size, &starts, types, refs, accounted, rep_cap, rep_issues, deadline)
    } else { (Vec::new(), None) };
    if let Some(text) = region_issue {
        let stopped = text.contains("representation budget") || text == WALK_STOP || text.contains("analysis deadline");
        if stopped { if status == "present" { status = "partial"; } } else { status = "malformed"; }
        issues.push(text);
    }
    let issue = if issues.is_empty() { None } else { Some(issues.join("; ")) };
    Body { status: status.into(), format: format.into(), rva, file_offset: Some(off), max_stack: Some(max_stack), init_locals: Some(flags_h & 0x10 != 0), local_tok, local_sig: local_sig_json, il_size, il_sha: Some(sha256_hex(il)), norm_sha: if status == "present" { Some(sha256_hex(norm.string().as_bytes())) } else { None }, count: (insns.len() as u32).saturating_add(truncated_n), decoded: insns.len() as u32, truncated: truncated_n, opcodes, anchors, regions, issue, calls, fields, strings, string_issues }
}
fn parse_regions(bytes: &[u8], mut section_off: usize, method_end: usize, il_size: u32, starts: &[u32], types: &[TypeRow], refs: &[Option<Named>], accounted: &mut usize, rep_cap: usize, rep_issues: &mut Vec<Issue>, deadline: std::time::Instant) -> (Vec<Json>, Option<String>) {
    let mut regions = Vec::new();
    let mut more = true;
    while more {
        if deadline_reached(deadline, rep_issues) { return (regions, Some(WALK_STOP.into())); }
        let Some(header_end) = section_off.checked_add(4) else { return (regions, Some("Exception section header leaves artifact".into())); };
        if header_end > method_end || header_end > bytes.len() { return (regions, Some("Exception section header leaves artifact".into())); }
        let header = u32_at(bytes, section_off).unwrap_or(0);
        let kind = header & 0xff;
        if kind & 0x3f != 1 { return (regions, Some(format!("Unsupported method data section kind {}", kind & 0x3f))); }
        let fat = kind & 0x40 != 0;
        let size = if fat { header >> 8 } else { (header >> 8) & 0xff };
        let clause = if fat { 24usize } else { 12 };
        let Some(claimed_end) = section_off.checked_add(size as usize) else { return (regions, Some("Exception section size leaves artifact".into())); };
        if size < 4 || claimed_end > method_end || claimed_end > bytes.len() { return (regions, Some("Exception section size leaves artifact".into())); }
        let (count, section_size) = if fat {
            if (size as usize - 4) % clause != 0 { return (regions, Some("Exception section size does not contain whole clauses".into())); }
            ((size as usize - 4) / clause, size as usize)
        } else if (size as usize - 4) % clause == 0 { ((size as usize - 4) / clause, size as usize) }
        else if size as usize >= clause && size as usize % clause == 0 { let count = size as usize / clause; (count, count.saturating_mul(clause).saturating_add(4)) }
        else { return (regions, Some("Exception section size does not contain whole clauses".into())); };
        let Some(section_end) = section_off.checked_add(section_size) else { return (regions, Some("Exception section size leaves artifact".into())); };
        if section_end > method_end || section_end > bytes.len() { return (regions, Some("Exception section size leaves artifact".into())); }
        if !fat && header >> 16 != 0 { return (regions, Some("Small exception section reserved bytes are nonzero".into())); }
        for index in 0..count {
            if deadline_reached(deadline, rep_issues) { return (regions, Some(WALK_STOP.into())); }
            let Some(at) = section_off.checked_add(4).and_then(|base| base.checked_add(index.saturating_mul(clause))) else { return (regions, Some("Exception section size leaves artifact".into())); };
            if at.checked_add(clause).map(|end| end > section_end || end > bytes.len()).unwrap_or(true) { return (regions, Some("Exception section size leaves artifact".into())); }
            let flags = if fat { u32_at(bytes, at).unwrap_or(0) } else { u16_at(bytes, at).unwrap_or(0) as u32 };
            let extra = u32_at(bytes, at + if fat { 20 } else { 8 }).unwrap_or(0);
            let try_offset = if fat { u32_at(bytes, at + 4).unwrap_or(0) } else { u16_at(bytes, at + 2).unwrap_or(0) as u32 };
            let try_length = if fat { u32_at(bytes, at + 8).unwrap_or(0) } else { bytes.get(at + 4).copied().unwrap_or(0) as u32 };
            let handler_offset = if fat { u32_at(bytes, at + 12).unwrap_or(0) } else { u16_at(bytes, at + 5).unwrap_or(0) as u32 };
            let handler_length = if fat { u32_at(bytes, at + 16).unwrap_or(0) } else { bytes.get(at + 7).copied().unwrap_or(0) as u32 };
            let (class_token, class_type, class_sha, identity, filter, class_issue) = clause_class(flags, extra, types, refs);
            let region = obj(vec![
                ("class_token", class_token.map(|t| s(&t)).unwrap_or(Null)),
                ("class_type", class_type.as_deref().map(s).unwrap_or(Null)),
                ("class_type_identity_resolved", match identity { Some(true) => b(true), Some(false) => b(false), None => Null }),
                ("class_type_name_sha256", class_sha.as_deref().map(s).unwrap_or(Null)),
                ("filter_offset", filter.map(|v| n(v as u64)).unwrap_or(Null)),
                ("flags", n(flags as u64)),
                ("handler_length", n(handler_length as u64)),
                ("handler_offset", n(handler_offset as u64)),
                ("try_length", n(try_length as u64)),
                ("try_offset", n(try_offset as u64)),
            ]);
            if !charge_row(accounted, region.string().len().max(1), rep_cap, rep_issues) {
                return (regions, Some("CIL representation budget was reached; later exception clauses were not emitted".into()));
            }
            regions.push(region);
            if let Some(text) = class_issue { return (regions, Some(text)); }
        }
        more = kind & 0x80 != 0;
        section_off = section_end;
    }
    let bounds: Vec<u32> = starts.iter().copied().chain(std::iter::once(il_size)).collect();
    for region in &regions {
        if let Some(text) = clause_issue(region, il_size, &bounds) { return (regions, Some(text)); }
    }
    (regions, None)
}
fn clause_class(flags: u32, extra: u32, types: &[TypeRow], refs: &[Option<Named>]) -> (Option<String>, Option<String>, Option<String>, Option<bool>, Option<u32>, Option<String>) {
    if flags == 1 { return (None, None, None, None, Some(extra), None); }
    if flags != 0 { return (None, None, None, None, None, None); }
    let table = extra >> 24;
    let row = extra & 0x00ff_ffff;
    let class = token(table, row);
    if row == 0 || !matches!(table, 1 | 2 | 0x1b) {
        return (Some(class.clone()), None, None, Some(false), None, Some(format!("Exception clause class token {class} does not name a type row")));
    }
    let named = if table == 2 { types.get(row as usize - 1).map(|t| (t.full.clone(), hex_bytes(&t.digest))) } else if table == 1 { refs.get(row as usize - 1).and_then(|t| t.as_ref()).map(|t| (t.full.clone(), hex_bytes(&t.digest))) } else { None };
    let resolved = match &named { Some(_) if table == 2 => true, _ => false };
    (Some(class), named.as_ref().map(|v| v.0.clone()), named.as_ref().map(|v| v.1.clone()), Some(resolved), None, None)
}
fn clause_issue(region: &Json, il_size: u32, bounds: &[u32]) -> Option<String> {
    let num = |key: &str| child(region, key).and_then(num_of).unwrap_or(0) as u32;
    let flags = num("flags");
    if !matches!(flags, 0 | 1 | 2 | 4) { return Some(format!("Exception clause has unsupported flags 0x{flags:x}")); }
    let aligned = |start: u32, length: u32, name: &str| {
        if start > il_size || length > il_size - start { return Some(format!("Exception clause {name} range leaves the method IL body")); }
        let end = start + length;
        if !bounds.contains(&start) || !bounds.contains(&end) { return Some(format!("Exception clause {name} range does not align with CIL instruction boundaries")); }
        None
    };
    if let Some(text) = aligned(num("try_offset"), num("try_length"), "try") { return Some(text); }
    if let Some(text) = aligned(num("handler_offset"), num("handler_length"), "handler") { return Some(text); }
    if flags == 1 {
        let filter = num("filter_offset");
        if let Some(text) = aligned(filter, 0, "filter") { return Some(text); }
        if !(filter < il_size && filter < num("handler_offset")) { return Some("Exception clause filter must start before its handler within the method IL body".into()); }
    }
    None
}
fn local_signature(bytes: &[u8], meta: &Meta, raw: u32, types: &[TypeRow], refs: &[Option<Named>], budget: &mut SigBudget) -> (Option<Json>, Option<String>, Option<&'static str>) {
    if raw == 0 { return (None, None, None); }
    let table = raw >> 24;
    let row = raw & 0x00ff_ffff;
    let tok = token(table, row);
    if table != 17 || row == 0 || row > meta.counts[17] {
        return (None, Some(format!("LocalVarSigTok {tok} does not name an existing StandAloneSig row")), Some("malformed"));
    }
    let Some(at) = row_at(meta, 17, row) else { return (None, Some(format!("LocalVarSigTok {tok} does not name an existing StandAloneSig row")), Some("malformed")); };
    let blob = match heap_blob(bytes, meta, read_index(bytes, at, meta.blob_ix).unwrap_or(0)) { Ok(blob) => blob, Err(detail) => return (None, Some(detail), Some("malformed")) };
    if blob.first().copied() != Some(0x07) { return (None, Some("StandAloneSig row does not contain a LocalVarSig".into()), Some("malformed")); }
    let Ok((count, width)) = compressed(blob, 1) else { return (None, Some("StandAloneSig row does not contain a LocalVarSig".into()), Some("malformed")); };
    if count == 0 || count > 0xfffe { return (None, Some(format!("LocalVarSig local count {count} is outside the ECMA-335 range")), Some("malformed")); }
    if (count as usize) > blob.len().saturating_sub(1) { return (None, Some("LocalVarSig local count leaves the signature".into()), Some("malformed")); }
    if !budget.room_for(count as usize) { return (None, Some(SIG_BUDGET.into()), Some("partial")); }
    let mut cursor = 1 + width;
    let mut context = false;
    for _ in 0..count {
        if budget.expired() { return (None, Some(WALK_STOP.into()), Some("partial")); }
        match render_type(blob, cursor, meta, bytes, types, refs, "local", budget) {
            Ok((text, next, _ops, named)) => {
                if !budget.charge(text.len()) { return (None, Some(SIG_BUDGET.into()), Some("partial")); }
                context |= named;
                cursor = next;
            }
            Err(detail) if detail == SIG_BUDGET || detail == WALK_STOP => return (None, Some(detail), Some("partial")),
            Err(detail) => return (None, Some(detail), Some("malformed")),
        }
    }
    if cursor != blob.len() { return (None, Some("Trailing LocalVarSig data".into()), Some("malformed")); }
    (Some(obj(vec![("has_context_dependent_types", b(context)), ("raw_sha256", s(&sha256_hex(blob)))])), None, None)
}

fn body_json(body: &Body) -> Json {
    let mut opcodes = BTreeMap::new();
    for (k, v) in &body.opcodes { opcodes.insert(k.clone(), n(*v as u64)); }
    obj(vec![
        ("status", s(&body.status)), ("header_format", s(&body.format)), ("rva", n(body.rva as u64)),
        ("file_offset", body.file_offset.map(|v| n(v as u64)).unwrap_or(Null)),
        ("max_stack", body.max_stack.map(|v| n(v as u64)).unwrap_or(Null)),
        ("init_locals", body.init_locals.map(b).unwrap_or(Null)),
        ("local_var_sig_token", body.local_tok.as_deref().map(s).unwrap_or(Null)),
        ("local_var_signature", body.local_sig.clone().unwrap_or(Null)),
        ("il_size", n(body.il_size as u64)),
        ("il_sha256", body.il_sha.as_deref().map(s).unwrap_or(Null)),
        ("normalized_il_sha256", body.norm_sha.as_deref().map(s).unwrap_or(Null)),
        ("instruction_count", n(body.count as u64)), ("decoded_instruction_count", n(body.decoded as u64)),
        ("truncated_instructions", n(body.truncated as u64)), ("opcode_counts", map_obj(opcodes)),
        ("anchors", arr(body.anchors.clone())), ("exception_regions", arr(body.regions.clone())),
        ("issue", body.issue.as_deref().map(s).unwrap_or(Null)),
    ])
}

fn public_key(blob: &[u8], flags: u32) -> Json {
    if blob.is_empty() { return obj(vec![("kind", s("none")), ("byte_length", n(0u64)), ("sha256", Null), ("token", Null)]); }
    let kind = if flags & 1 == 0 { "public-key-token" } else { "public-key" };
    let sha = sha256_hex(blob);
    let token_text = if kind == "public-key" {
        let digest = Sha1::hash(blob);
        let mut tail = digest[digest.len()-8..].to_vec();
        tail.reverse();
        Some(hex_bytes(&tail))
    } else if blob.len() == 8 { Some(hex_bytes(blob)) } else { None };
    obj(vec![("kind", s(kind)), ("byte_length", n(blob.len() as u64)), ("sha256", s(&sha)), ("token", token_text.as_deref().map(s).unwrap_or(Null))])
}

struct SpecRow { token: String, name: Option<String>, declaring: Option<String>, identity: Option<String> }
struct Facts { module: Option<Json>, assembly: Option<Json>, refs: Vec<Json>, ref_names: Vec<String>, resources: Vec<Json>, attributes: Vec<Json>, frameworks: Vec<String>, types: Vec<TypeRow>, type_refs: Vec<Option<Named>>, fields: Vec<FieldRow>, methods: Vec<MethodRow>, member_refs: Vec<RefRow>, specs: Vec<SpecRow>, exported: Vec<Json>, nesting_read: bool, issues: Vec<Issue>, unresolved: Vec<Json>, accounted: usize }

fn read_name(bytes: &[u8], meta: &Meta, index: u32, issues: &mut Vec<Issue>, unresolved: &mut Vec<Json>, scope: &str, kind: &str, column: &str, token_text: &str, offset: Option<usize>, accounted: &mut usize, cap: usize) -> Option<String> {
    let cost = string_cost(bytes, meta, index, cap.saturating_sub(*accounted));
    if cost > 0 && !charge_row(accounted, cost, cap, issues) { return None; }
    Some(copy_prepaid(bytes, meta, index, issues, scope, offset, Some((unresolved, kind, column, token_text))))
}
fn promote_signature(issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>, sig: &Sig) {
    if sig.status == "decoded" { return; }
    let Some(detail) = sig.issue.as_deref() else {
        if sig.status != "partial" { issues.push(issue("invalid-row", scope, offset, "signature was not decoded")); }
        return;
    };
    if detail == SIG_BUDGET || detail == WALK_STOP { return; }
    if issues.iter().any(|item| item.scope == scope && item.detail == detail) { return; }
    issues.push(issue(if sig.status == "malformed" || sig.status == "unsupported" { "invalid-row" } else { "invalid-row" }, scope, offset, detail));
}
fn promote_body(issues: &mut Vec<Issue>, scope: &str, body: &Body) {
    if body.status != "malformed" { return; }
    let detail = body.issue.clone().unwrap_or_else(|| "method body could not be decoded".into());
    if issues.iter().any(|item| item.scope == scope && item.detail == detail) { return; }
    issues.push(issue("invalid-row", scope, body.file_offset, &detail));
}

fn note_invalid_coded(decoded: &Coded, issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>, column: &str) {
    if let Coded::Invalid(reason) = decoded {
        issues.push(issue("invalid-row", scope, offset, &format!("{column} is invalid: {reason}")));
    }
}
enum RowMap { Absent, Ready(Vec<u32>), Skipped }
fn reserve_slots(count: u32, elem: usize, accounted: &mut usize, cap: usize, issues: &mut Vec<Issue>) -> Option<usize> {
    if count == 0 { return Some(0); }
    let Ok(n) = usize::try_from(count) else {
        let _ = charge_row(accounted, cap.saturating_add(1), cap, issues);
        return None;
    };
    let Some(bytes) = n.checked_mul(elem).filter(|bytes| *bytes > 0) else {
        let _ = charge_row(accounted, cap.saturating_add(1), cap, issues);
        return None;
    };
    if !charge_row(accounted, bytes, cap, issues) { return None; }
    Some(n)
}
fn read_pointer_table(bytes: &[u8], meta: &Meta, ptr_table: usize, target_table: usize, issues: &mut Vec<Issue>, ptr_name: &str, target_name: &str, accounted: &mut usize, cap: usize, deadline: std::time::Instant) -> RowMap {
    let rows = meta.counts[ptr_table];
    if rows == 0 { return RowMap::Absent; }
    if deadline_reached(deadline, issues) { return RowMap::Skipped; }
    let Some(n) = reserve_slots(rows, std::mem::size_of::<u32>(), accounted, cap, issues) else { return RowMap::Skipped; };
    let mut out = Vec::new();
    if out.try_reserve_exact(n).is_err() {
        *accounted = accounted.saturating_sub(n.saturating_mul(std::mem::size_of::<u32>()));
        let _ = charge_row(accounted, cap.saturating_add(1), cap, issues);
        return RowMap::Skipped;
    }
    let width = index_width(&meta.counts, &[target_table]);
    let target_count = meta.counts[target_table];
    for row in 1..=rows {
        if row % 64 == 0 && deadline_reached(deadline, issues) { return RowMap::Skipped; }
        let Some(at) = row_at(meta, ptr_table, row) else {
            issues.push(issue("invalid-row", &format!("metadata.{ptr_name}"), None, &format!("{ptr_name} row {row} is not addressable")));
            out.push(0);
            continue;
        };
        let target = read_index(bytes, at, width).unwrap_or(0);
        if target == 0 || target > target_count {
            issues.push(issue("invalid-row", &format!("metadata.{ptr_name}:{}", token(ptr_table as u32, row)), Some(at), &format!("{ptr_name} row {row} points at {target_name} row {target}, which is outside 1..={target_count}")));
            out.push(0);
        } else {
            out.push(target);
        }
    }
    RowMap::Ready(out)
}
fn accept_list(start: u32, next: u32, total: u32, issues: &mut Vec<Issue>, scope: &str, offset: Option<usize>, column: &str) -> (Option<u32>, Option<u32>, u32) {
    match list_range(start, next, total) {
        Ok(range) => range,
        Err(detail) => {
            issues.push(issue("invalid-row", scope, offset, &format!("{column} {detail}")));
            (None, None, 0)
        }
    }
}
fn member_owners(types: &[TypeRow], map: Option<&[u32]>, target_count: u32, fields: bool, types_complete: bool, issues: &mut Vec<Issue>, accounted: &mut usize, cap: usize, deadline: std::time::Instant) -> (Vec<Option<usize>>, bool) {
    if target_count == 0 { return (Vec::new(), true); }
    let Some(n) = reserve_slots(target_count, std::mem::size_of::<Option<usize>>(), accounted, cap, issues) else { return (Vec::new(), false); };
    let identity = if map.is_none() {
        let Some(entries) = reserve_slots(target_count, std::mem::size_of::<u32>(), accounted, cap, issues) else { return (Vec::new(), false); };
        let mut rows = Vec::new();
        if rows.try_reserve_exact(entries).is_err() {
            let _ = charge_row(accounted, cap.saturating_add(1), cap, issues);
            return (Vec::new(), false);
        }
        rows.extend(1..=target_count);
        Some(rows)
    } else { None };
    let logical: &[u32] = match (&identity, map) {
        (_, Some(map)) => map,
        (Some(rows), None) => rows.as_slice(),
        (None, None) => &[],
    };
    let mut owners = Vec::new();
    if owners.try_reserve_exact(n).is_err() {
        *accounted = accounted.saturating_sub(n.saturating_mul(std::mem::size_of::<Option<usize>>()));
        let _ = charge_row(accounted, cap.saturating_add(1), cap, issues);
        return (Vec::new(), false);
    }
    owners.resize(n, None);
    let mut finished = true;
    let mut steps = 0u32;
    for (ty_index, ty) in types.iter().enumerate() {
        let (first, last) = if fields { (ty.field_first, ty.field_last) } else { (ty.method_first, ty.method_last) };
        let (Some(start), Some(end)) = (first, last) else { continue };
        let mut list_row = start;
        while list_row <= end {
            if steps % 64 == 0 && std::time::Instant::now() >= deadline {
                let _ = deadline_reached(deadline, issues);
                finished = false;
                break;
            }
            steps = steps.saturating_add(1);
            if let Some(target) = logical.get((list_row as usize).wrapping_sub(1)).copied() {
                if target >= 1 && (target as usize) <= owners.len() {
                    let slot = &mut owners[(target as usize) - 1];
                    if slot.is_some() && *slot != Some(ty_index) {
                        let name = if fields { "Field" } else { "MethodDef" };
                        issues.push(issue("invalid-row", &format!("metadata.{name}"), None, &format!("{name} row {target} is listed for more than one type")));
                    } else {
                        *slot = Some(ty_index);
                    }
                }
            }
            if list_row == u32::MAX { break; }
            list_row += 1;
        }
        if !finished { break; }
    }
    if finished && types_complete {
        let name = if fields { "Field" } else { "MethodDef" };
        for (index, slot) in owners.iter().enumerate() {
            if slot.is_none() {
                issues.push(issue("invalid-row", &format!("metadata.{name}"), None, &format!("{name} row {} has no TypeDef owner", index + 1)));
            }
        }
    }
    (owners, finished && types_complete)
}
fn worker_count(rows: u32) -> usize {
    if rows < PARALLEL_ROW_MIN { return 1; }
    let n = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    n.clamp(1, 8).min(rows as usize)
}
fn lane_ranges(rows: u32, workers: usize) -> Vec<(u32, u32)> {
    if rows == 0 { return Vec::new(); }
    if workers <= 1 { return vec![(1, rows)]; }
    let chunk = (rows as usize + workers - 1) / workers;
    let mut ranges = Vec::new();
    let mut start = 1usize;
    let last = rows as usize;
    while start <= last {
        let end = (start + chunk - 1).min(last);
        ranges.push((start as u32, end as u32));
        start = end + 1;
    }
    ranges
}
struct SpanOut<T> { items: Vec<T>, used: usize, issues: Vec<Issue>, unresolved: Vec<Json>, complete: bool }
fn run_span<T, F>(start: u32, end: u32, cap: usize, deadline: std::time::Instant, step: &F) -> SpanOut<T>
where F: Fn(u32, &mut usize, usize, &mut Vec<Issue>, &mut Vec<Json>, std::time::Instant) -> Option<T> {
    let mut items = Vec::new();
    let mut used = 0usize;
    let mut issues = Vec::new();
    let mut unresolved = Vec::new();
    if end < start { return SpanOut { items, used, issues, unresolved, complete: true }; }
    for row in start..=end {
        match step(row, &mut used, cap, &mut issues, &mut unresolved, deadline) {
            Some(item) => items.push(item),
            None => return SpanOut { items, used, issues, unresolved, complete: false },
        }
    }
    SpanOut { items, used, issues, unresolved, complete: true }
}
fn span_rows<T, F>(rows: u32, min_row: usize, accounted: &mut usize, cap: usize, issues: &mut Vec<Issue>, unresolved: &mut Vec<Json>, deadline: std::time::Instant, step: F) -> Vec<T>
where
    T: Send,
    F: Fn(u32, &mut usize, usize, &mut Vec<Issue>, &mut Vec<Json>, std::time::Instant) -> Option<T> + Sync + Send,
{
    if rows == 0 { return Vec::new(); }
    let remaining = cap.saturating_sub(*accounted);
    let workers = worker_count(rows);
    let parallel = workers > 1 && (rows as usize).saturating_mul(min_row) <= remaining;
    let ranges = if parallel { lane_ranges(rows, workers) } else { vec![(1, rows)] };
    let shares = if !parallel {
        vec![remaining]
    } else {
        let widths: Vec<usize> = ranges.iter().map(|(start, end)| (*end - *start + 1) as usize).collect();
        let leftover = remaining.saturating_sub(widths.iter().copied().sum::<usize>().saturating_mul(min_row));
        let parts = widths.len().max(1);
        widths.iter().enumerate().map(|(index, width)| width.saturating_mul(min_row).saturating_add(leftover / parts).saturating_add(if index + 1 == parts { leftover % parts } else { 0 })).collect()
    };
    let parts: Vec<SpanOut<T>> = if ranges.len() <= 1 {
        vec![run_span(ranges[0].0, ranges[0].1, shares[0], deadline, &step)]
    } else {
        let step = &step;
        std::thread::scope(|scope| {
            let mut joins = Vec::new();
            for (index, (start, end)) in ranges.iter().copied().enumerate() {
                let share = shares[index];
                joins.push(scope.spawn(move || run_span(start, end, share, deadline, step)));
            }
            joins.into_iter().map(|join| join.join().unwrap_or_else(|err| std::panic::resume_unwind(err))).collect()
        })
    };
    let mut out = Vec::new();
    for part in parts {
        let complete = part.complete;
        out.extend(part.items);
        *accounted = accounted.saturating_add(part.used);
        issues.extend(part.issues);
        unresolved.extend(part.unresolved);
        if !complete { break; }
    }
    out
}
fn collect(bytes: &[u8], meta: &Meta, sections: &[Section], rep_cap: usize, resource: Option<(usize, u32)>, deadline: std::time::Instant) -> Facts {
    let mut issues = Vec::new();
    let mut unresolved = Vec::new();
    let mut accounted = 0usize;
    let charge = |accounted: &mut usize, n: usize, issues: &mut Vec<Issue>| charge_row(accounted, n, rep_cap, issues);
    let module = if meta.tables.first().and_then(|t| t.as_ref()).map(|t| t.rows) == Some(1) {
        if let Some(at) = row_at(meta, 0, 1) {
            let generation = u16_at(bytes, at).unwrap_or(0);
            let name_ix = read_index(bytes, at+2, meta.string_ix).unwrap_or(0);
            let mvid_ix = read_index(bytes, at+2+meta.string_ix, meta.guid_ix).unwrap_or(0);
            let enc_ix = read_index(bytes, at+2+meta.string_ix+meta.guid_ix, meta.guid_ix).unwrap_or(0);
            let base_ix = read_index(bytes, at+2+meta.string_ix+meta.guid_ix*2, meta.guid_ix).unwrap_or(0);
            let name = noted_string(bytes, meta, name_ix, &mut issues, "metadata.Module", Some(at), &mut accounted, rep_cap);
            let mvid = noted_guid(bytes, meta, mvid_ix, &mut issues, "metadata.Module", Some(at));
            let enc = noted_guid(bytes, meta, enc_ix, &mut issues, "metadata.Module", Some(at));
            let base = noted_guid(bytes, meta, base_ix, &mut issues, "metadata.Module", Some(at));
            Some(obj(vec![("name", s(&name)), ("generation", n(generation as u64)), ("mvid", mvid.as_deref().map(s).unwrap_or(Null)), ("enc_id", enc.as_deref().map(s).unwrap_or(Null)), ("enc_base_id", base.as_deref().map(s).unwrap_or(Null)), ("token", s("0x00000001")), ("row_offset", n(at as u64))]))
        } else {
            issues.push(issue("invalid-row", "metadata.Module", None, "Module row is not addressable"));
            None
        }
    } else { None };
    if meta.tables.first().and_then(|t| t.as_ref()).map(|t| t.rows) != Some(1) && meta.tables.first().and_then(|t| t.as_ref()).is_some() {
        issues.push(issue("invalid-row", "metadata.Module", meta.tables[0].as_ref().map(|t| t.offset), &format!("Module table must contain exactly one row; found {}", meta.counts[0])));
    }
    let assembly = if meta.counts[32] == 1 {
        if let Some(at) = row_at(meta, 32, 1) {
            let hash_alg = u32_at(bytes, at).unwrap_or(0);
            let version = format!("{}.{}.{}.{}", u16_at(bytes, at+4).unwrap_or(0), u16_at(bytes, at+6).unwrap_or(0), u16_at(bytes, at+8).unwrap_or(0), u16_at(bytes, at+10).unwrap_or(0));
            let flags = u32_at(bytes, at+12).unwrap_or(0);
            let mut cursor = at + 16;
            let key_ix = read_index(bytes, cursor, meta.blob_ix).unwrap_or(0); cursor += meta.blob_ix;
            let name_ix = read_index(bytes, cursor, meta.string_ix).unwrap_or(0); cursor += meta.string_ix;
            let culture_ix = read_index(bytes, cursor, meta.string_ix).unwrap_or(0);
            let name = noted_string(bytes, meta, name_ix, &mut issues, "metadata.Assembly", Some(at), &mut accounted, rep_cap);
            let culture = noted_string(bytes, meta, culture_ix, &mut issues, "metadata.Assembly", Some(at), &mut accounted, rep_cap);
            let key = noted_blob(bytes, meta, key_ix, &mut issues, "metadata.Assembly", Some(at));
            Some(obj(vec![("name", s(&name)), ("version", s(&version)), ("culture", if culture.is_empty() { Null } else { s(&culture) }), ("flags", n(flags as u64)), ("hash_algorithm", n(hash_alg as u64)), ("public_key", public_key(key, flags)), ("token", s(&token(32, 1))), ("row_offset", n(at as u64))]))
        } else {
            issues.push(issue("invalid-row", "metadata.Assembly", None, "Assembly row is not addressable"));
            None
        }
    } else { if meta.counts[32] > 1 { issues.push(issue("invalid-row", "metadata.Assembly", meta.tables.get(32).and_then(|t| t.as_ref()).map(|t| t.offset), &format!("Assembly table can contain at most one row; found {}", meta.counts[32]))); } None };
    let scope_w = coded_width(2, &coded_tables("ResolutionScope").1, &meta.counts);
    let raw_refs = span_rows(meta.counts[1], 128, &mut accounted, rep_cap, &mut issues, &mut unresolved, deadline, |row, accounted, cap, issues, unresolved, deadline| {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 128, cap, issues) { return None; }
        let Some(at) = row_at(meta, 1, row) else { return None; };
        let scope_raw = read_index(bytes, at, scope_w).unwrap_or(0);
        let mut cursor = at + scope_w;
        let name_index = read_index(bytes, cursor, meta.string_ix).unwrap_or(0);
        let Some(name) = read_name(bytes, meta, name_index, issues, unresolved, &format!("metadata.TypeRef:{}", token(1, row)), "typeref", "name", &token(1, row), Some(at), accounted, cap) else { return None; };
        cursor += meta.string_ix;
        let namespace_index = read_index(bytes, cursor, meta.string_ix).unwrap_or(0);
        let Some(namespace) = read_name(bytes, meta, namespace_index, issues, unresolved, &format!("metadata.TypeRef:{}", token(1, row)), "typeref", "namespace", &token(1, row), Some(at), accounted, cap) else { return None; };
        let (enclosing, valid) = match decode_coded(scope_raw, "ResolutionScope", &meta.counts) {
            Coded::Valid { table: 1, row: parent, .. } => (Some(parent), true),
            Coded::Invalid(reason) => { issues.push(issue("invalid-row", &format!("metadata.TypeRef:{}", token(1, row)), Some(at), &format!("TypeRef ResolutionScope coded index 0x{scope_raw:x} is invalid: {reason}"))); (None, false) }
            _ => (None, true),
        };
        Some((namespace, name, enclosing, valid))
    });
    let typeref_complete = raw_refs.len() as u32 == meta.counts[1];
    let (type_refs, typeref_faults) = name_type_refs(&raw_refs, typeref_complete, &mut accounted, rep_cap, &mut issues, deadline);
    for (index, detail) in typeref_faults {
        issues.push(issue("invalid-row", &format!("metadata.TypeRef:{}", token(1, index as u32 + 1)), None, detail));
    }
    let mut enclosing = BTreeMap::new();
    let mut nesting_read = true;
    for row in 1..=meta.counts[41] {
        if deadline_reached(deadline, &mut issues) || !charge_row(&mut accounted, 64, rep_cap, &mut issues) { nesting_read = false; break; }
        let Some(at) = row_at(meta, 41, row) else {
            nesting_read = false;
            issues.push(issue("invalid-row", "metadata.NestedClass", None, "NestedClass row is not addressable"));
            break;
        };
        let nested = read_index(bytes, at, index_width(&meta.counts, &[2])).unwrap_or(0);
        let parent = read_index(bytes, at + index_width(&meta.counts, &[2]), index_width(&meta.counts, &[2])).unwrap_or(0);
        if nested == 0 || parent == 0 || nested > meta.counts[2] || parent > meta.counts[2] {
            nesting_read = false;
            issues.push(issue("invalid-row", &format!("metadata.NestedClass:{}", token(41, row)), Some(at), &format!("NestedClass nested row {nested} or enclosing row {parent} is outside TypeDef")));
            continue;
        }
        enclosing.insert(nested, parent);
    }
    let field_ptr = read_pointer_table(bytes, meta, 3, 4, &mut issues, "FieldPtr", "Field", &mut accounted, rep_cap, deadline);
    let method_ptr = read_pointer_table(bytes, meta, 5, 6, &mut issues, "MethodPtr", "MethodDef", &mut accounted, rep_cap, deadline);
    let param_ptr = read_pointer_table(bytes, meta, 7, 8, &mut issues, "ParamPtr", "Param", &mut accounted, rep_cap, deadline);
    let pointed = |map: &RowMap, fallback: u32| match map { RowMap::Ready(rows) => rows.len() as u32, RowMap::Absent => fallback, RowMap::Skipped => 0 };
    let field_total = pointed(&field_ptr, meta.counts[4]);
    let method_total = pointed(&method_ptr, meta.counts[6]);
    let param_total = pointed(&param_ptr, meta.counts[8]);
    let field_w = index_width(&meta.counts, &[3, 4]);
    let method_w = index_width(&meta.counts, &[5, 6]);
    let td_w = coded_width(2, &coded_tables("TypeDefOrRef").1, &meta.counts);
    let raw_types = span_rows(meta.counts[2], 256, &mut accounted, rep_cap, &mut issues, &mut unresolved, deadline, |row, accounted, cap, issues, unresolved, deadline| {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 256, cap, issues) { return None; }
        let Some(at) = row_at(meta, 2, row) else { return None; };
        let flags = u32_at(bytes, at).unwrap_or(0);
        let mut cursor = at + 4;
        let name_index = read_index(bytes, cursor, meta.string_ix).unwrap_or(0);
        let Some(name) = read_name(bytes, meta, name_index, issues, unresolved, &format!("metadata.TypeDef:{}", token(2, row)), "typedef", "name", &token(2, row), Some(at), accounted, cap) else { return None; };
        cursor += meta.string_ix;
        let namespace_index = read_index(bytes, cursor, meta.string_ix).unwrap_or(0);
        let Some(namespace) = read_name(bytes, meta, namespace_index, issues, unresolved, &format!("metadata.TypeDef:{}", token(2, row)), "typedef", "namespace", &token(2, row), Some(at), accounted, cap) else { return None; };
        cursor += meta.string_ix;
        let extends_raw = read_index(bytes, cursor, td_w).unwrap_or(0); cursor += td_w;
        let field_list = read_index(bytes, cursor, field_w).unwrap_or(0); cursor += field_w;
        let method_list = read_index(bytes, cursor, method_w).unwrap_or(0);
        let extends = match decode_coded(extends_raw, "TypeDefOrRef", &meta.counts) {
            Coded::Valid { token, .. } => Some(token),
            Coded::Null => None,
            Coded::Invalid(reason) => {
                issues.push(issue("invalid-row", &format!("metadata.TypeDef:{}", token(2, row)), Some(at), &format!("TypeDef Extends coded index 0x{extends_raw:x} is invalid: {reason}")));
                None
            }
        };
        Some((row, at, flags, namespace, name, extends, field_list, method_list, enclosing.get(&row).copied()))
    });
    let mut types: Vec<TypeRow> = Vec::new();
    for (i, (row, at, flags, namespace, name, extends, field_list, method_list, parent)) in raw_types.iter().enumerate() {
        let scope = format!("metadata.TypeDef:{}", token(2, *row));
        let next_field = raw_types.get(i+1).map(|t| t.6).unwrap_or(field_total.saturating_add(1));
        let next_method = raw_types.get(i+1).map(|t| t.7).unwrap_or(method_total.saturating_add(1));
        let (ff, fl, fc) = accept_list(*field_list, next_field, field_total, &mut issues, &scope, Some(*at), "FieldList");
        let (mf, ml, mc) = accept_list(*method_list, next_method, method_total, &mut issues, &scope, Some(*at), "MethodList");
        let parent_named = parent.and_then(|p| types.iter().find(|t| t.token == token(2, p)));
        let named = frame_name(namespace, name, parent_named.map(|t| Named { namespace: t.namespace.clone(), name: t.name.clone(), full: t.full.clone(), display: t.display.clone(), digest: t.digest.clone() }).as_ref());
        types.push(TypeRow { token: token(2, *row), row_offset: *at, namespace: namespace.clone(), name: name.clone(), full: named.full.clone(), display: named.display, digest: named.digest, flags: *flags, extends: extends.clone(), enclosing: parent.map(|p| token(2, p)), field_first: ff, field_last: fl, field_count: fc, method_first: mf, method_last: ml, method_count: mc });
    }
    let typedef_complete = raw_types.len() as u32 == meta.counts[2];
    let field_map = match &field_ptr { RowMap::Ready(rows) => Some(rows.as_slice()), _ => None };
    let method_map = match &method_ptr { RowMap::Ready(rows) => Some(rows.as_slice()), _ => None };
    let (field_owners, _) = if matches!(field_ptr, RowMap::Skipped) { (Vec::new(), false) } else { member_owners(&types, field_map, meta.counts[4], true, typedef_complete, &mut issues, &mut accounted, rep_cap, deadline) };
    let (method_owners, _) = if matches!(method_ptr, RowMap::Skipped) { (Vec::new(), false) } else { member_owners(&types, method_map, meta.counts[6], false, typedef_complete, &mut issues, &mut accounted, rep_cap, deadline) };
    let fields = span_rows(meta.counts[4], 128, &mut accounted, rep_cap, &mut issues, &mut unresolved, deadline, |row, accounted, cap, issues, unresolved, deadline| {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 128, cap, issues) { return None; }
        let Some(at) = row_at(meta, 4, row) else { return None; };
        let flags = u16_at(bytes, at).unwrap_or(0);
        let name_index = read_index(bytes, at+2, meta.string_ix).unwrap_or(0);
        let Some(name) = read_name(bytes, meta, name_index, issues, unresolved, &format!("metadata.Field:{}", token(4, row)), "field", "name", &token(4, row), Some(at), accounted, cap) else { return None; };
        let blob_ix = read_index(bytes, at+2+meta.string_ix, meta.blob_ix).unwrap_or(0);
        let blob = noted_blob(bytes, meta, blob_ix, issues, &format!("metadata.Field:{}", token(4, row)), Some(at));
        let signature = {
            let mut budget = SigBudget { accounted, cap, issues, deadline };
            decode_sig(blob, meta, bytes, &types, &type_refs, &mut budget)
        };
        promote_signature(issues, &format!("metadata.Field:{}", token(4, row)), Some(at), &signature);
        let owner = field_owners.get(row as usize - 1).and_then(|idx| idx.and_then(|i| types.get(i)));
        Some(FieldRow { token: token(4, row), row_offset: at, declaring_token: owner.map(|t| t.token.clone()), declaring: owner.map(|t| t.full.clone()), name, flags, signature, constant: None })
    });
    let mut fields = fields;
    attach_constants(bytes, meta, &mut fields, &mut accounted, rep_cap, &mut issues, deadline);
    let mut member_refs = Vec::new();
    let parent_w = coded_width(3, &coded_tables("MemberRefParent").1, &meta.counts);
    for row in 1..=meta.counts[10] {
        if deadline_reached(deadline, &mut issues) || !charge(&mut accounted, 128, &mut issues) { break; }
        let Some(at) = row_at(meta, 10, row) else { break; };
        let parent_raw = read_index(bytes, at, parent_w).unwrap_or(0);
        let mut cursor = at + parent_w;
        let name_index = read_index(bytes, cursor, meta.string_ix).unwrap_or(0);
        let Some(name) = read_name(bytes, meta, name_index, &mut issues, &mut unresolved, &format!("metadata.MemberRef:{}", token(10, row)), "memberref", "name", &token(10, row), Some(at), &mut accounted, rep_cap) else { break; }; cursor += meta.string_ix;
        let blob = noted_blob(bytes, meta, read_index(bytes, cursor, meta.blob_ix).unwrap_or(0), &mut issues, &format!("metadata.MemberRef:{}", token(10, row)), Some(at));
        let signature = {
            let mut budget = SigBudget { accounted: &mut accounted, cap: rep_cap, issues: &mut issues, deadline };
            decode_sig(blob, meta, bytes, &types, &type_refs, &mut budget)
        };
        let decoded_parent = decode_coded(parent_raw, "MemberRefParent", &meta.counts);
        note_invalid_coded(&decoded_parent, &mut issues, &format!("metadata.MemberRef:{}", token(10, row)), Some(at), "MemberRef parent");
        if matches!(decoded_parent, Coded::Null) {
            issues.push(issue("invalid-row", &format!("metadata.MemberRef:{}", token(10, row)), Some(at), "MemberRef parent coded index is null"));
        }
        let (parent_token, parent_name, digest) = match decoded_parent {
            Coded::Valid { table: 2, row, token } => { let ty = types.get(row as usize - 1); (Some(token), ty.map(|t| t.full.clone()), ty.map(|t| t.digest.clone())) }
            Coded::Valid { table: 1, row, token } => { let ty = type_refs.get(row as usize - 1).and_then(|t| t.as_ref()); (Some(token), ty.map(|t| t.full.clone()), ty.map(|t| t.digest.clone())) }
            Coded::Valid { table: 27, row, token } => {
                (Some(token), type_spec_parent_name(bytes, meta, row, &types, &type_refs), None)
            }
            Coded::Valid { token, .. } => (Some(token), None, None),
            _ => (None, None, None),
        };
        let identity = nominal_identity(&name, digest.as_deref(), &signature);
        promote_signature(&mut issues, &format!("metadata.MemberRef:{}", token(10, row)), Some(at), &signature);
        member_refs.push(RefRow { token: token(10, row), row_offset: at, parent_token, parent_name, name, signature, identity });
    }
    let member_field = |raw: u32| {
        if raw >> 24 != 0x0a { return false; }
        member_refs.iter().find(|r| r.token == token(0x0a, raw & 0x00ff_ffff)).map(|r| r.signature.kind == "field").unwrap_or(false)
    };
    let param_w = index_width(&meta.counts, &[7, 8]);
    let method_rows = span_rows(meta.counts[6], 256, &mut accounted, rep_cap, &mut issues, &mut unresolved, deadline, |row, accounted, cap, issues, unresolved, deadline| {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 256, cap, issues) { return None; }
        let Some(at) = row_at(meta, 6, row) else { return None; };
        let rva = u32_at(bytes, at).unwrap_or(0);
        let impl_flags = u16_at(bytes, at+4).unwrap_or(0);
        let flags = u16_at(bytes, at+6).unwrap_or(0);
        let name_index = read_index(bytes, at+8, meta.string_ix).unwrap_or(0);
        let Some(name) = read_name(bytes, meta, name_index, issues, unresolved, &format!("metadata.MethodDef:{}", token(6, row)), "method", "name", &token(6, row), Some(at), accounted, cap) else { return None; };
        let blob = noted_blob(bytes, meta, read_index(bytes, at+8+meta.string_ix, meta.blob_ix).unwrap_or(0), issues, &format!("metadata.MethodDef:{}", token(6, row)), Some(at));
        let signature = {
            let mut budget = SigBudget { accounted, cap, issues, deadline };
            decode_sig(blob, meta, bytes, &types, &type_refs, &mut budget)
        };
        promote_signature(issues, &format!("metadata.MethodDef:{}", token(6, row)), Some(at), &signature);
        let param_list = read_index(bytes, at + 8 + meta.string_ix + meta.blob_ix, param_w).unwrap_or(0);
        let owner = method_owners.get(row as usize - 1).and_then(|idx| idx.and_then(|i| types.get(i)));
        let body = read_body(bytes, sections, meta, rva, impl_flags, flags, &member_field, &types, &type_refs, accounted, cap, issues, deadline);
        promote_body(issues, &format!("metadata.MethodDef:{}", token(6, row)), &body);
        let method = MethodRow { token: token(6, row), row_offset: at, declaring_token: owner.map(|t| t.token.clone()), declaring: owner.map(|t| t.full.clone()), name, rva, impl_flags, flags, signature, body, code_type: match impl_flags & 3 { 0 => "il", 1 => "native", 2 => "optil", _ => "runtime" }.into(), managed_kind: if impl_flags & 4 == 0 { "managed" } else { "unmanaged" }.into(), pinvoke: flags & 0x2000 != 0, internal: impl_flags & 0x1000 != 0 };
        Some((method, (row, param_list, at)))
    });
    let mut methods = Vec::new();
    let mut param_lists = Vec::new();
    for (method, param) in method_rows {
        for gap in &method.body.string_issues {
            issues.push(issue("invalid-user-string", "metadata.#US", None, gap));
        }
        param_lists.push(param);
        methods.push(method);
    }
    for (index, (row, list, at)) in param_lists.iter().enumerate() {
        if deadline_reached(deadline, &mut issues) { break; }
        let next = param_lists.get(index + 1).map(|item| item.1).unwrap_or(param_total.saturating_add(1));
        let _ = accept_list(*list, next, param_total, &mut issues, &format!("metadata.MethodDef:{}", token(6, *row)), Some(*at), "ParamList");
    }
    let mut refs_json = Vec::new();
    let mut ref_names = Vec::new();
    let asm_w_blob = meta.blob_ix;
    for row in 1..=meta.counts[35] {
        if deadline_reached(deadline, &mut issues) || !charge(&mut accounted, 128, &mut issues) { break; }
        let Some(at) = row_at(meta, 35, row) else { break; };
        let version = format!("{}.{}.{}.{}", u16_at(bytes, at).unwrap_or(0), u16_at(bytes, at+2).unwrap_or(0), u16_at(bytes, at+4).unwrap_or(0), u16_at(bytes, at+6).unwrap_or(0));
        let flags = u32_at(bytes, at+8).unwrap_or(0);
        let mut cursor = at + 12;
        let key_ix = read_index(bytes, cursor, asm_w_blob).unwrap_or(0); cursor += asm_w_blob;
        let name = noted_string(bytes, meta, read_index(bytes, cursor, meta.string_ix).unwrap_or(0), &mut issues, &format!("metadata.AssemblyRef:{}", token(35, row)), Some(at), &mut accounted, rep_cap); cursor += meta.string_ix;
        let culture = noted_string(bytes, meta, read_index(bytes, cursor, meta.string_ix).unwrap_or(0), &mut issues, &format!("metadata.AssemblyRef:{}", token(35, row)), Some(at), &mut accounted, rep_cap); cursor += meta.string_ix;
        let hash = noted_blob(bytes, meta, read_index(bytes, cursor, asm_w_blob).unwrap_or(0), &mut issues, &format!("metadata.AssemblyRef:{}", token(35, row)), Some(at));
        let key = noted_blob(bytes, meta, key_ix, &mut issues, &format!("metadata.AssemblyRef:{}", token(35, row)), Some(at));
        ref_names.push(name.clone());
        refs_json.push(obj(vec![("name", s(&name)), ("version", s(&version)), ("culture", if culture.is_empty() { Null } else { s(&culture) }), ("flags", n(flags as u64)), ("public_key_or_token", public_key(key, flags)), ("hash_value_sha256", if hash.is_empty() { Null } else { s(&sha256_hex(hash)) }), ("hash_value_length", n(hash.len() as u64)), ("token", s(&token(35, row))), ("row_offset", n(at as u64))]));
    }
    ref_names.sort();
    ref_names.dedup();
    let mut resources = Vec::new();
    let impl_w = coded_width(2, &coded_tables("Implementation").1, &meta.counts);
    for row in 1..=meta.counts[40] {
        if deadline_reached(deadline, &mut issues) || !charge(&mut accounted, 128, &mut issues) { break; }
        let Some(at) = row_at(meta, 40, row) else { break; };
        let declared = u32_at(bytes, at).unwrap_or(0);
        let flags = u32_at(bytes, at+4).unwrap_or(0);
        let name = noted_string(bytes, meta, read_index(bytes, at+8, meta.string_ix).unwrap_or(0), &mut issues, &format!("metadata.ManifestResource:{}", token(40, row)), Some(at), &mut accounted, rep_cap);
        let raw = read_index(bytes, at+8+meta.string_ix, impl_w).unwrap_or(0);
        let decoded = decode_coded(raw, "Implementation", &meta.counts);
        note_invalid_coded(&decoded, &mut issues, &format!("metadata.ManifestResource:{}", token(40, row)), Some(at), "ManifestResource implementation");
        let embedded = matches!(decoded, Coded::Null);
        let implementation = match &decoded { Coded::Valid { token, .. } => Some(token.clone()), _ => None };
        let visibility = match flags & 7 { 1 => "public", 2 => "private", _ => "unknown" };
        let mut data_length = Null;
        let mut data_sha = Null;
        if embedded {
            let scope = format!("metadata.ManifestResource:{}", token(40, row));
            match resource {
                None => issues.push(issue("invalid-resource", &scope, None, "Embedded resource offset leaves the CLI resources directory")),
                Some((dir_off, dir_size)) if dir_size < 4 || declared as u64 > dir_size as u64 - 4 => issues.push(issue("invalid-resource", &scope, Some(dir_off), "Embedded resource offset leaves the CLI resources directory")),
                Some((dir_off, dir_size)) => {
                    let Some(start) = dir_off.checked_add(declared as usize) else {
                        issues.push(issue("invalid-resource", &scope, Some(dir_off), "Embedded resource offset leaves the CLI resources directory"));
                        resources.push(obj(vec![("data_length", data_length), ("data_sha256", data_sha), ("declared_offset", n(declared as u64)), ("embedded", b(embedded)), ("flags", n(flags as u64)), ("implementation_token", implementation.as_deref().map(s).unwrap_or(Null)), ("name", s(&name)), ("row_offset", n(at as u64)), ("token", s(&token(40, row))), ("visibility", s(visibility))]));
                        continue;
                    };
                    let len = u32_at(bytes, start).unwrap_or(0);
                    data_length = n(len as u64);
                    if len as u64 > dir_size as u64 - declared as u64 - 4 {
                        issues.push(issue("invalid-resource", &scope, Some(start), "Embedded resource length leaves the CLI resources directory"));
                    } else if let Some(data) = bytes.get(start + 4..start + 4 + len as usize) {
                        data_sha = s(&sha256_hex(data));
                    }
                }
            }
        }
        resources.push(obj(vec![("data_length", data_length), ("data_sha256", data_sha), ("declared_offset", n(declared as u64)), ("embedded", b(embedded)), ("flags", n(flags as u64)), ("implementation_token", implementation.as_deref().map(s).unwrap_or(Null)), ("name", s(&name)), ("row_offset", n(at as u64)), ("token", s(&token(40, row))), ("visibility", s(visibility))]));
    }
    let mut attributes = Vec::new();
    let mut frameworks = Vec::new();
    let hca_w = coded_width(5, &coded_tables("HasCustomAttribute").1, &meta.counts);
    let cat_w = coded_width(3, &coded_tables("CustomAttributeType").1, &meta.counts);
    for row in 1..=meta.counts[12] {
        if deadline_reached(deadline, &mut issues) || !charge(&mut accounted, 64, &mut issues) { break; }
        let Some(at) = row_at(meta, 12, row) else { break; };
        let parent_raw = read_index(bytes, at, hca_w).unwrap_or(0);
        let type_raw = read_index(bytes, at + hca_w, cat_w).unwrap_or(0);
        let blob = noted_blob(bytes, meta, read_index(bytes, at + hca_w + cat_w, meta.blob_ix).unwrap_or(0), &mut issues, &format!("metadata.CustomAttribute:{}", token(12, row)), Some(at));
        let parent_decoded = decode_coded(parent_raw, "HasCustomAttribute", &meta.counts);
        note_invalid_coded(&parent_decoded, &mut issues, &format!("metadata.CustomAttribute:{}", token(12, row)), Some(at), "CustomAttribute parent");
        let type_decoded = decode_coded(type_raw, "CustomAttributeType", &meta.counts);
        note_invalid_coded(&type_decoded, &mut issues, &format!("metadata.CustomAttribute:{}", token(12, row)), Some(at), "CustomAttribute constructor");
        let parent = match parent_decoded { Coded::Valid { token, .. } => token, _ => token(0, 0) };
        let constructor = match type_decoded { Coded::Valid { token, table, row, .. } => Some((token, table, row)), _ => None };
        let type_name = constructor.as_ref().and_then(|(_, table, row)| {
            if *table == 6 { methods.iter().find(|m| m.token == token(6, *row)).and_then(|m| m.declaring.clone()) }
            else if *table == 10 { member_refs.iter().find(|m| m.token == token(10, *row)).and_then(|m| m.parent_name.clone()) }
            else { None }
        });
        let decoded = if type_name.as_deref() == Some("System.Runtime.Versioning.TargetFrameworkAttribute") { fixed_string(blob) } else { None };
        if parent == token(32, 1) { if let Some(text) = &decoded { frameworks.push(text.clone()); } }
        attributes.push(obj(vec![("parent_token", s(&parent)), ("constructor_token", constructor.as_ref().map(|(t, _, _)| s(t)).unwrap_or(Null)), ("type_name", type_name.as_deref().map(s).unwrap_or(Null)), ("value_length", n(blob.len() as u64)), ("value_sha256", s(&sha256_hex(blob))), ("decoded_fixed_string", decoded.as_deref().map(s).unwrap_or(Null)), ("token", s(&token(12, row))), ("row_offset", n(at as u64))]));
    }
    frameworks.sort();
    frameworks.dedup();
    let mut exported = Vec::new();
    for row in 1..=meta.counts[39] {
        if deadline_reached(deadline, &mut issues) || !charge(&mut accounted, 128, &mut issues) { break; }
        let Some(at) = row_at(meta, 39, row) else { break; };
        let flags = u32_at(bytes, at).unwrap_or(0);
        let type_def_id = u32_at(bytes, at+4).unwrap_or(0);
        let mut cursor = at + 8;
        let name = noted_string(bytes, meta, read_index(bytes, cursor, meta.string_ix).unwrap_or(0), &mut issues, &format!("metadata.ExportedType:{}", token(39, row)), Some(at), &mut accounted, rep_cap); cursor += meta.string_ix;
        let namespace = noted_string(bytes, meta, read_index(bytes, cursor, meta.string_ix).unwrap_or(0), &mut issues, &format!("metadata.ExportedType:{}", token(39, row)), Some(at), &mut accounted, rep_cap); cursor += meta.string_ix;
        let raw = read_index(bytes, cursor, impl_w).unwrap_or(0);
        let implementation_decoded = decode_coded(raw, "Implementation", &meta.counts);
        note_invalid_coded(&implementation_decoded, &mut issues, &format!("metadata.ExportedType:{}", token(39, row)), Some(at), "ExportedType implementation");
        let implementation = match implementation_decoded { Coded::Valid { token, .. } => Some(token), _ => None };
        exported.push(obj(vec![("token", s(&token(39, row))), ("row_offset", n(at as u64)), ("namespace", s(&namespace)), ("name", s(&name)), ("flags", n(flags as u64)), ("forwarder", b(flags & 0x0020_0000 != 0)), ("type_def_id", n(type_def_id as u64)), ("implementation_token", implementation.as_deref().map(s).unwrap_or(Null))]));
    }
    let mut specs = Vec::new();
    let spec_w = coded_width(1, &coded_tables("MethodDefOrRef").1, &meta.counts);
    for row in 1..=meta.counts[43] {
        if deadline_reached(deadline, &mut issues) || !charge(&mut accounted, 128, &mut issues) { break; }
        let Some(at) = row_at(meta, 43, row) else { break; };
        let method_raw = read_index(bytes, at, spec_w).unwrap_or(0);
        let blob = noted_blob(bytes, meta, read_index(bytes, at + spec_w, meta.blob_ix).unwrap_or(0), &mut issues, &format!("metadata.MethodSpec:{}", token(43, row)), Some(at));
        let method_decoded = decode_coded(method_raw, "MethodDefOrRef", &meta.counts);
        note_invalid_coded(&method_decoded, &mut issues, &format!("metadata.MethodSpec:{}", token(43, row)), Some(at), "MethodSpec method");
        if matches!(method_decoded, Coded::Null) {
            issues.push(issue("invalid-row", &format!("metadata.MethodSpec:{}", token(43, row)), Some(at), "MethodSpec method coded index is null"));
        }
        let (name, declaring, base_identity, arity) = match method_decoded {
            Coded::Valid { table: 6, row: method_row, .. } => {
                let method = methods.iter().find(|m| m.token == token(6, method_row));
                let identity = method.and_then(|m| nominal_identity(&m.name, m.declaring_token.as_ref().and_then(|t| types.iter().find(|ty| ty.token == *t)).map(|t| t.digest.as_slice()), &m.signature));
                (method.map(|m| m.name.clone()), method.and_then(|m| m.declaring.clone()), identity, method.and_then(|m| if m.signature.status == "decoded" { Some(m.signature.generic.unwrap_or(0)) } else { None }))
            }
            Coded::Valid { table: 10, row: ref_row, .. } => {
                let member = member_refs.iter().find(|m| m.token == token(10, ref_row));
                (member.map(|m| m.name.clone()), member.and_then(|m| m.parent_name.clone()), member.and_then(|m| m.identity.clone()), member.and_then(|m| if m.signature.status == "decoded" { Some(m.signature.generic.unwrap_or(0)) } else { None }))
            }
            _ => (None, None, None, None),
        };
        let instantiation = {
            let mut budget = SigBudget { accounted: &mut accounted, cap: rep_cap, issues: &mut issues, deadline };
            instantiation_types(blob, meta, bytes, &types, &type_refs, &mut budget)
        };
        let identity = match (base_identity.as_deref(), instantiation, arity) {
            (Some(base), Some((count, Some(resolved))), Some(expected)) if count == expected => instantiation_identity(base, &resolved),
            _ => None,
        };
        specs.push(SpecRow { token: token(43, row), name, declaring, identity });
    }
    Facts { module, assembly, refs: refs_json, ref_names, resources, attributes, frameworks, types, type_refs, fields, methods, member_refs, specs, exported, nesting_read, issues, unresolved, accounted }
}
fn type_spec_parent_name(bytes: &[u8], meta: &Meta, row: u32, types: &[TypeRow], refs: &[Option<Named>]) -> Option<String> {
    let at = row_at(meta, 27, row)?;
    let index = read_index(bytes, at, meta.blob_ix)?;
    let signature = heap_blob(bytes, meta, index).ok()?;
    let operand = match signature {
        [0x15, 0x11 | 0x12, ..] => 2,
        [0x11 | 0x12, ..] => 1,
        _ => return None,
    };
    let (coded, _) = compressed(signature, operand).ok()?;
    match decode_coded(coded, "TypeDefOrRef", &meta.counts) {
        Coded::Valid { table: 2, row, .. } => types.get(row as usize - 1).map(|ty| ty.full.clone()),
        Coded::Valid { table: 1, row, .. } => refs.get(row as usize - 1)?.as_ref().map(|ty| ty.full.clone()),
        _ => None,
    }
}

fn instantiation_types(blob: &[u8], meta: &Meta, bytes: &[u8], types: &[TypeRow], refs: &[Option<Named>], budget: &mut SigBudget) -> Option<(u32, Option<String>)> {
    if blob.first().copied() != Some(0x0a) { return None; }
    let (count, width) = compressed(blob, 1).ok()?;
    if count == 0 { return None; }
    if (count as usize) > blob.len().saturating_sub(1) || !budget.room_for(count as usize) { return None; }
    let mut cursor = 1 + width;
    let mut ops = Vec::new();
    for _ in 0..count {
        if budget.expired() { return None; }
        let (text, next, mut more, _) = render_type(blob, cursor, meta, bytes, types, refs, "type", budget).ok()?;
        if !budget.charge(text.len()) { return None; }
        ops.append(&mut more);
        cursor = next;
    }
    if cursor != blob.len() { return None; }
    Some((count, resolved_sha(blob, &ops)))
}
fn instantiation_identity(base: &str, resolved: &str) -> Option<String> {
    let mut raw = b"managed-method-instantiation-v1\0".to_vec();
    raw.extend(hex_decode(base)?);
    raw.extend(hex_decode(resolved)?);
    Some(sha256_hex(&raw))
}

fn fixed_string(blob: &[u8]) -> Option<String> {
    if blob.len() < 5 || u16::from_le_bytes([blob[0], blob[1]]) != 1 || blob[2] == 0xff { return None; }
    let (len, width) = compressed(blob, 2).ok()?;
    let start = 2 + width;
    let end = start.checked_add(len as usize)?;
    if end > blob.len() { return None; }
    let text = String::from_utf8(blob[start..end].to_vec()).ok()?;
    if end.checked_add(2)? > blob.len() { return None; }
    let named = u16::from_le_bytes([blob[end], blob[end + 1]]) as usize;
    if named > blob.len() { return None; }
    let mut cursor = end + 2;
    for _ in 0..named {
        let kind = *blob.get(cursor)?;
        if kind != 0x53 && kind != 0x54 { return None; }
        cursor += 1;
        let mut elem = *blob.get(cursor)?;
        cursor += 1;
        if elem == 0x55 {
            cursor = skip_ser_string(blob, cursor)?;
            elem = 0x08;
        } else if elem == 0x1d {
            let inner = *blob.get(cursor)?;
            cursor += 1;
            cursor = skip_ser_string(blob, cursor)?;
            let (count, count_width) = compressed(blob, cursor).ok()?;
            if count as usize > blob.len() { return None; }
            cursor = cursor.checked_add(count_width)?;
            for _ in 0..count {
                cursor = skip_fixed_elem(blob, cursor, inner)?;
            }
            continue;
        }
        cursor = skip_ser_string(blob, cursor)?;
        cursor = skip_fixed_elem(blob, cursor, elem)?;
    }
    if cursor != blob.len() { return None; }
    Some(text)
}
fn skip_ser_string(blob: &[u8], at: usize) -> Option<usize> {
    if blob.get(at).copied() == Some(0xff) { return Some(at + 1); }
    let (len, width) = compressed(blob, at).ok()?;
    let end = at.checked_add(width)?.checked_add(len as usize)?;
    if end > blob.len() { None } else { Some(end) }
}
fn skip_fixed_elem(blob: &[u8], at: usize, elem: u8) -> Option<usize> {
    let width = match elem {
        0x02 | 0x04 | 0x05 => Some(1),
        0x03 | 0x06 | 0x07 => Some(2),
        0x08 | 0x09 | 0x0c => Some(4),
        0x0a | 0x0b | 0x0d => Some(8),
        0x0e => return skip_ser_string(blob, at),
        _ => return None,
    }?;
    let end = at.checked_add(width)?;
    if end > blob.len() { None } else { Some(end) }
}

fn flag_names(flags: u32) -> Json {
    let mut names = Vec::new();
    for (mask, name) in [(0x1u32, "il-only"), (0x2, "32-bit-required"), (0x4, "il-library"), (0x8, "strong-name-signed"), (0x10, "native-entry-point"), (0x1_0000, "track-debug-data"), (0x2_0000, "32-bit-preferred")] {
        if flags & mask != 0 { names.push(s(name)); }
    }
    arr(names)
}
fn bit32(flags: u32) -> &'static str { let pair = flags & 0x0002_0002; if pair == 0x2 { "required" } else if pair == 0x0002_0002 { "preferred" } else { "none" } }

fn table_counts(meta: &Meta) -> Json {
    let mut map = BTreeMap::new();
    for (i, table) in meta.tables.iter().enumerate() { if table.is_some() { map.insert(TABLE_NAMES[i].to_string(), n(meta.counts[i] as u64)); } }
    map_obj(map)
}
fn issues_json(issues: &[Issue], cap: usize) -> Json {
    arr(issues.iter().map(|issue| {
        let mut fields = vec![("code", s(issue.code)), ("scope", s(&issue.scope)), ("offset", issue.offset.map(|v| n(v as u64)).unwrap_or(Null)), ("detail", s(&issue.detail))];
        if issue.limit { fields.push(("limit", obj(vec![("control_kind", s("parameter")), ("parameter", s("max_metadata_representation_bytes")), ("effective_value", n(cap as u64)), ("unit", s("bytes")), ("minimum", n(1u64)), ("maximum", Num(RESIDENT_BUDGET.to_string())), ("default_value", n(REPRESENTATION_DEFAULT as u64)), ("applies_at", s("next_call"))]))); }
        obj(fields)
    }).collect())
}
fn provider() -> Json { obj(vec![("id", s("rea-dotnet-static")), ("name", s("REA managed static analysis provider")), ("version", s("1"))]) }
fn file_name(path: &str) -> String { std::path::Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or("artifact").to_string() }

fn evidence(operation: &str, path: &str, sha: &str, architecture: Option<&str>, parameters: Json, result: Json, limitations: Vec<String>, locations: Vec<Json>) -> Json {
    let identity = obj(vec![("architecture", architecture.map(s).unwrap_or(Null)), ("format", s("pe")), ("kind", s("file")), ("selection", Null), ("sha256", s(sha))]);
    let name = file_name(path);
    let location_json = arr(locations);
    let record = obj(vec![
        ("analysis_profile", Null), ("authority", s("shipped-artifact")), ("caller_input_path", s(path)), ("confidence", s("observed")),
        ("environment", Null), ("evidence_format", n(2u64)), ("evidence_links", arr(vec![])),
        ("limitations", arr(limitations.iter().map(|t| s(t)).collect())),
        ("locations", location_json),
        ("normalized_result", result), ("operation", s(operation)), ("parameters", parameters), ("predicate_type", s("rea.analysis")),
        ("provider", provider()), ("raw_result", Null), ("relationship_coverage", Null),
        ("subject", obj(vec![("identity", identity), ("local_path", s(path)), ("name", s(&name))])),
    ]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing the record here keeps this producer and every verifier
    // of the record on one derivation, so the record this producer mints is
    // the record the canonical verifier reads back.
    let record = crate::evidence_bundle::seal_evidence_record(record);
    let _retained = remember_evidence(&record);
    record
}
struct EvidenceCache { records: BTreeMap<String, Json>, sizes: BTreeMap<String, usize>, order: std::collections::VecDeque<String>, bytes: usize }
fn evidence_store() -> &'static std::sync::Mutex<EvidenceCache> {
    static STORE: std::sync::OnceLock<std::sync::Mutex<EvidenceCache>> = std::sync::OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(EvidenceCache { records: BTreeMap::new(), sizes: BTreeMap::new(), order: std::collections::VecDeque::new(), bytes: 0 }))
}
fn remember_evidence(value: &Json) -> bool {
    let Some(id) = child(value, "evidence_id").and_then(text_of) else { return false; };
    let size = value.string().len();
    let mut guard = evidence_store().lock().unwrap_or_else(|poison| poison.into_inner());
    drop_evidence(&mut guard, id);
    if size > EVIDENCE_QUOTA { return false; }
    while guard.bytes.saturating_add(size) > EVIDENCE_QUOTA {
        let Some(old) = guard.order.pop_front() else { break; };
        if let Some(old_size) = guard.sizes.remove(&old) {
            guard.records.remove(&old);
            guard.bytes = guard.bytes.saturating_sub(old_size);
        }
    }
    if guard.bytes.saturating_add(size) > EVIDENCE_QUOTA { return false; }
    guard.bytes = guard.bytes.saturating_add(size);
    guard.order.push_back(id.to_string());
    guard.sizes.insert(id.to_string(), size);
    guard.records.insert(id.to_string(), value.clone());
    true
}
fn drop_evidence(cache: &mut EvidenceCache, id: &str) {
    if let Some(size) = cache.sizes.remove(id) {
        cache.records.remove(id);
        cache.bytes = cache.bytes.saturating_sub(size);
        cache.order.retain(|item| item != id);
    }
}
fn recall_evidence(id: &str) -> std::result::Result<Json, String> {
    let guard = evidence_store().lock().unwrap_or_else(|poison| poison.into_inner());
    guard.records.get(id).cloned().ok_or_else(|| format!("retained evidence {id} is not loaded in this process; pass the complete record"))
}
fn evidence_retained_bytes() -> usize {
    evidence_store().lock().unwrap_or_else(|poison| poison.into_inner()).bytes
}
fn evidence_digest_ok(id: &str) -> bool {
    id.starts_with("ev_") && id.len() == 67 && id[3..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn authenticate(value: &Json, operation: &str, label: &str) -> std::result::Result<(), String> {
    let record = as_obj(value).map_err(|_| format!("{label} must be an evidence object"))?;
    if text_of(field(record, "operation").ok_or("evidence is missing operation")?) != Some(operation) {
        return Err(format!("{label} must be {operation} evidence"));
    }
    let id = text_of(field(record, "evidence_id").ok_or("evidence is missing evidence_id")?).ok_or("evidence_id must be text")?;
    if !evidence_digest_ok(id) { return Err("evidence_id is not an ev_ digest".into()); }
    // The identifier is the canonical digest of the record's own semantic
    // fields, so this verification and the producer of the record derive it
    // the same way. A record that fails the semantic field list keeps the
    // digest result already checked above.
    let semantic = authenticate_semantic_evidence(value);
    let expect = crate::evidence_bundle::evidence_id(value);
    if id != expect { return Err(format!("{label} evidence_id does not authenticate the record")); }
    if let Err(error) = semantic {
        if error == "Evidence semantic identifier does not match its record" {
            return Err(format!("{label} evidence_id does not authenticate the record"));
        }
    }
    Ok(())
}
fn resolve_evidence(value: &Json) -> std::result::Result<Json, String> {
    if child(value, "kind").and_then(text_of) == Some("retained-evidence") {
        let id = text_of(child(value, "evidence_id").unwrap_or(&Null)).ok_or("retained-evidence requires evidence_id")?;
        if !evidence_digest_ok(id) { return Err("evidence_id is not an ev_ digest".into()); }
        return recall_evidence(id);
    }
    Ok(value.clone())
}
fn path_locations(path: &str) -> Vec<Json> { vec![obj(vec![("kind", s("artifact-path")), ("path", s(path))])] }
fn file_offset_location(offset: i64) -> Json { obj(vec![("kind", s("file-offset")), ("offset", Num(offset.to_string()))]) }

fn artifact_ref(path: &str, sha: &str, len: usize) -> Json {
    obj(vec![("byte_length", n(len as u64)), ("format", s("pe")), ("path", s(path)), ("sha256", s(sha))])
}
fn metadata_summary(meta: Option<&Meta>, status: &str, streams: bool) -> Json {
    match meta {
        Some(meta) => {
            let mut names = meta.streams.clone();
            names.sort();
            let mut fields = vec![("status", s(status)), ("table_row_counts", table_counts(meta)), ("version", s(&meta.version))];
            if streams { fields.push(("stream_names", arr(names.iter().map(|n| s(n)).collect()))); }
            obj(fields)
        }
        None => {
            let mut fields = vec![("status", s(status)), ("table_row_counts", obj(vec![])), ("version", Null)];
            if streams { fields.push(("stream_names", arr(vec![]))); }
            obj(fields)
        }
    }
}

fn parameters_of(args: &Json) -> Json {
    let Ok(map) = as_obj(args) else { return args.clone(); };
    let mut out = BTreeMap::new();
    for (key, value) in map {
        if key == "path" { continue; }
        out.insert(key.clone(), value.clone());
    }
    if let Some(path) = field(map, "path").and_then(text_of) { out.insert("input_path".into(), s(path)); }
    Obj(out.into())
}

fn load_image(path: &str, bytes: Vec<u8>, rep: usize) -> std::result::Result<Image, String> {
    let rep = representation_cap(bytes.len(), rep);
    let sha = sha256_hex(&bytes);
    match read_pe(&bytes) {
        Ok((machine, architecture, optional, section_count, characteristics, sections, cli, mut issues)) => {
            let meta = if let Some(cli) = &cli {
                if cli.meta_size as usize > rep { issues.push(issue("resource-limit", "metadata.representation", None, "Declared metadata size exceeds max_metadata_representation_bytes")); issues.last_mut().unwrap().limit = true; None }
                else { match read_meta(&bytes, &sections, cli) { Ok(meta) => Some(meta), Err(issue) => { issues.push(issue); None } } }
            } else { None };
            Ok(Image { bytes, sha, path: path.into(), machine, architecture, optional, section_count, characteristics, sections, cli, meta, issues, pe_ok: true, rep_cap: rep })
        }
        Err(detail) => return Err(detail),
    }
}

fn classification(image: &Image, facts: Option<&Facts>) -> Json {
    let Some(cli) = &image.cli else {
        let malformed = image.issues.iter().any(|i| i.code != "invalid-directory" || image.pe_ok) && image.pe_ok && image.issues.iter().any(|i| i.scope.starts_with("cli"));
        let status = if !image.pe_ok || malformed { "malformed" } else { "not-managed" };
        let code = if malformed || !image.pe_ok { "cli-directory-malformed" } else { "cli-directory-absent" };
        let detail = image.issues.first().map(|i| i.detail.as_str()).unwrap_or("The PE has no CLI data directory; managed metadata and CIL are unavailable.");
        let implementation = if malformed || !image.pe_ok { "unknown" } else { "not-managed" };
        return obj(vec![
            ("container", s("pe")),
            ("evidence", arr(vec![obj(vec![("code", s(code)), ("detail", s(detail)), ("file_offset", Null)])])),
            ("implementation", s(implementation)),
            ("managed_architecture", s("unknown")),
            ("runtime_family", s("unknown")),
            ("status", s(status)),
        ]);
    };
    let mut evidence = vec![obj(vec![("code", s("cli-header-observed")), ("detail", s("A file-backed PE CLI header and metadata root were admitted.")), ("file_offset", n(cli.header_offset as u64))])];
    let frameworks = facts.map(|f| f.frameworks.clone()).unwrap_or_default();
    let names = facts.map(|f| f.ref_names.clone()).unwrap_or_default();
    let has_unity = names.iter().any(|n| n == "UnityEngine" || n.starts_with("UnityEngine."));
    let has_fw = frameworks.iter().any(|v| v.starts_with(".NETFramework,"));
    let has_modern = frameworks.iter().any(|v| v.starts_with(".NETCoreApp,"));
    let has_std = frameworks.iter().any(|v| v.starts_with(".NETStandard,"));
    if cli.ready { evidence.push(obj(vec![("code", s("ready-to-run-signature-observed")), ("detail", s("The managed native header has the ReadyToRun signature.")), ("file_offset", Null)])); }
    if has_unity { evidence.push(obj(vec![("code", s("unity-reference-observed")), ("detail", s("The admitted AssemblyRef table contains a UnityEngine reference.")), ("file_offset", Null)])); }
    if has_fw { evidence.push(obj(vec![("code", s("target-framework-observed")), ("detail", s("An assembly-level TargetFrameworkAttribute names .NET Framework.")), ("file_offset", Null)])); }
    if has_modern { evidence.push(obj(vec![("code", s("target-framework-observed")), ("detail", s("An assembly-level TargetFrameworkAttribute names modern .NET.")), ("file_offset", Null)])); }
    if has_std { evidence.push(obj(vec![("code", s("target-framework-observed")), ("detail", s("An assembly-level TargetFrameworkAttribute names .NET Standard, an API specification that does not identify a runtime family.")), ("file_offset", Null)])); }
    let runtime = if cli.ready { "modern-dotnet" } else if cli.flags & 1 == 0 { "mixed-clr-native" } else if has_unity { "unity-mono" } else if has_fw { "dotnet-framework" } else if has_modern { "modern-dotnet" } else { "unknown" };
    if runtime == "mixed-clr-native" { evidence.push(obj(vec![("code", s("cli-il-only-clear")), ("detail", s("COMIMAGE_FLAGS_ILONLY is clear, so managed and native analysis must remain composed.")), ("file_offset", n(cli.header_offset as u64 + 16))])); }
    let implementation = if cli.ready { "cil-and-ready-to-run" } else if cli.flags & 1 == 0 { "cpp-cli-mixed" } else if image.meta.as_ref().map(|m| m.counts[6] == 0).unwrap_or(true) { "metadata-only" } else { "cil" };
    let managed_arch = if image.architecture != "x86" || cli.flags & 1 == 0 { image.architecture.as_str() } else { match bit32(cli.flags) { "required" => "x86", "preferred" => "anycpu-prefer-32", _ => "anycpu" } };
    evidence.push(obj(vec![("code", s("managed-architecture-derived")), ("detail", s(&format!("Managed architecture {managed_arch} is derived from PE machine and CLI flags."))), ("file_offset", n(cli.header_offset as u64 + 16))]));
    let status = if image.meta.is_some() { "managed" } else { "malformed" };
    obj(vec![("container", s("pe")), ("evidence", arr(evidence)), ("implementation", s(if image.meta.is_some() { implementation } else { "unknown" })), ("managed_architecture", s(if image.meta.is_some() { managed_arch } else { "unknown" })), ("runtime_family", s(if image.meta.is_some() { runtime } else if cli.ready { "modern-dotnet" } else if cli.flags & 1 == 0 { "mixed-clr-native" } else { "unknown" })), ("status", s(status))])
}

fn cli_json(cli: &Cli) -> Json {
    let entry = if cli.entry == 0 { obj(vec![("kind", s("none")), ("value", Null)]) } else if cli.flags & 0x10 != 0 { obj(vec![("kind", s("native-rva")), ("value", s(&format!("0x{:x}", cli.entry)))]) } else { obj(vec![("kind", s("metadata-token")), ("value", s(&format!("0x{:08x}", cli.entry)))]) };
    obj(vec![("entry_point", entry), ("flag_names", flag_names(cli.flags)), ("flags", n(cli.flags as u64)), ("header_offset", n(cli.header_offset as u64)), ("header_size", n(cli.header_size as u64)), ("managed_native_header_rva", n(cli.native_rva as u64)), ("managed_native_header_size", n(cli.native_size as u64)), ("metadata_rva", n(cli.meta_rva as u64)), ("metadata_size", n(cli.meta_size as u64)), ("ready_to_run_signature", b(cli.ready)), ("resources_rva", n(cli.res_rva as u64)), ("resources_size", n(cli.res_size as u64)), ("runtime_version", s(&format!("{}.{}", cli.major, cli.minor))), ("strong_name_rva", n(cli.sn_rva as u64)), ("strong_name_size", n(cli.sn_size as u64))])
}
fn pe_json(image: &Image) -> Json {
    obj(vec![("architecture", s(&image.architecture)), ("characteristics", n(image.characteristics as u64)), ("cli", image.cli.as_ref().map(cli_json).unwrap_or(Null)), ("machine", n(image.machine as u64)), ("machine_hex", s(&hex4(image.machine))), ("optional_header", s(&image.optional)), ("section_count", n(image.section_count as u64))])
}

pub(super) fn inspect_artifact(
    path: &str, bytes: Vec<u8>, rep: usize, parameters: Json,
) -> std::result::Result<Json, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_ANALYSIS_MS);
    let image = load_image(path, bytes, rep)?;
    let facts = image.meta.as_ref().map(|meta| collect(&image.bytes, meta, &image.sections, image.rep_cap, resource_dir(&image), deadline));
    let mut issues = image.issues.clone();
    if let Some(facts) = &facts { issues.extend(facts.issues.iter().map(|i| Issue { code: i.code, scope: i.scope.clone(), offset: i.offset, detail: i.detail.clone(), limit: i.limit })); }
    let status = if image.meta.is_none() { if image.cli.is_none() && image.pe_ok && image.issues.iter().all(|i| i.scope == "pe.signature") { "absent" } else if image.cli.is_none() && image.pe_ok { "absent" } else { "malformed" } } else if issues.is_empty() { "complete" } else { "partial" };
    let coverage = if image.cli.is_none() && image.pe_ok && image.meta.is_none() && !image.issues.iter().any(|i| i.scope.starts_with("cli")) { "unavailable" } else if issues.is_empty() && image.meta.is_some() { "complete" } else { "partial" };
    let mut limitations = Vec::new();
    if !issues.is_empty() { limitations.push("At least one metadata or resource item could not be read; coverage is partial.".into()); }
    if image.cli.is_none() { limitations.push(image.issues.first().map(|i| i.detail.clone()).unwrap_or_else(|| "The PE has no CLI data directory; managed metadata and CIL are unavailable.".into())); }
    limitations.push("Static inspection did not load the assembly, resolve dependencies through a CLR, decompile C#, or execute target code.".into());
    let result = obj(vec![
        ("artifact", artifact_ref(&image.path, &image.sha, image.bytes.len())),
        ("assembly", facts.as_ref().and_then(|f| f.assembly.clone()).unwrap_or(Null)),
        ("attributes", arr(facts.as_ref().map(|f| f.attributes.clone()).unwrap_or_default())),
        ("classification", classification(&image, facts.as_ref())),
        ("coverage", obj(vec![("issues", issues_json(&issues, image.rep_cap)), ("state", s(coverage))])),
        ("limitations", arr(limitations.iter().map(|t| s(t)).collect())),
        ("metadata", metadata_summary(image.meta.as_ref(), status, true)),
        ("module", facts.as_ref().and_then(|f| f.module.clone()).unwrap_or(Null)),
        ("pe", pe_json(&image)),
        ("references", arr(facts.as_ref().map(|f| f.refs.clone()).unwrap_or_default())),
        ("resources", arr(facts.as_ref().map(|f| f.resources.clone()).unwrap_or_default())),
        ("target_frameworks", arr(facts.as_ref().map(|f| f.frameworks.iter().map(|t| s(t)).collect()).unwrap_or_default())),
    ]);
    // metadata summary for a present meta includes stream_names; the schema requires it on artifact metadata.
    let result = if let Obj(mut map) = result {
        if let Some(Obj(meta)) = map.get_mut("metadata") { if image.meta.is_some() && !meta.contains_key("stream_names") {} }
        Obj(map)
    } else { result };
    let mut locations = Vec::new();
    if let Some(cli) = &image.cli {
        locations.push(obj(vec![("end", n((cli.header_offset as u64) + cli.header_size as u64)), ("kind", s("file-offset-range")), ("start", n(cli.header_offset as u64))]));
    } else {
        locations.push(file_offset_location(0));
    }
    if let Some(module) = facts.as_ref().and_then(|f| f.module.as_ref()) {
        if let Some(offset) = child(module, "row_offset").and_then(num_of) { locations.push(file_offset_location(offset)); }
    }
    if let Some(assembly) = facts.as_ref().and_then(|f| f.assembly.as_ref()) {
        if let Some(offset) = child(assembly, "row_offset").and_then(num_of) { locations.push(file_offset_location(offset)); }
    }
    Ok(evidence("inspect_managed_artifact", path, &image.sha, Some(&image.architecture), parameters, result, limitations, locations))
}

fn type_selected(ty: &TypeRow, names: &[String]) -> bool {
    if names.is_empty() { return true; }
    let nested = ty.enclosing.is_some();
    names.iter().any(|name| name == &ty.full || (nested && name == &ty.name))
}

pub(super) fn inspect_members(
    path: &str, bytes: Vec<u8>, rep: usize, parameters: Json, names: &[String],
) -> std::result::Result<(Json, Vec<u8>), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_ANALYSIS_MS);
    let image = load_image(path, bytes, rep)?;
    let Some(meta) = image.meta.as_ref() else { return Err(image.issues.first().map(|i| i.detail.clone()).unwrap_or_else(|| "CLI metadata was not admitted".into())); };
    let facts = collect(&image.bytes, meta, &image.sections, image.rep_cap, resource_dir(&image), deadline);
    let selected: Vec<&TypeRow> = facts.types.iter().filter(|t| type_selected(t, &names)).collect();
    let selected_tokens: Vec<String> = selected.iter().map(|t| t.token.clone()).collect();
    let keep = |token: &Option<String>| names.is_empty() || token.as_ref().map(|t| selected_tokens.iter().any(|s| s == t)).unwrap_or(false);
    let mut unmatched = Vec::new();
    for name in names { if !facts.types.iter().any(|t| type_selected(t, &[name.clone()])) { unmatched.push(s(name)); } }
    let mut issues = image.issues.clone();
    issues.extend(facts.issues.clone());
    let mut user = BTreeMap::new();
    let mut calls = Vec::new();
    let mut accesses = Vec::new();
    let mut string_issues = Vec::new();
    let methods: Vec<&MethodRow> = facts.methods.iter().filter(|m| keep(&m.declaring_token)).collect();
    for method in &methods {
        for call in &method.body.calls {
            let map = as_obj(call).ok();
            let raw = map.and_then(|m| field(m, "raw")).and_then(num_of).unwrap_or(0) as u32;
            let opcode = map.and_then(|m| field(m, "opcode")).and_then(text_of).unwrap_or("");
            let offset = map.and_then(|m| field(m, "offset")).and_then(num_of).unwrap_or(0);
            let tok = token(raw >> 24, raw & 0x00ff_ffff);
            let (kind, name, declaring, identity) = resolve_target(&facts, raw, &keep);
            calls.push(obj(vec![("caller", s(&method_label(method))), ("caller_token", s(&method.token)), ("il_offset", n(offset as u64)), ("opcode", s(opcode)), ("target_declaring_type", declaring.as_deref().map(s).unwrap_or(Null)), ("target_identity_sha256", identity.as_deref().map(s).unwrap_or(Null)), ("target_kind", s(kind)), ("target_name", name.as_deref().map(s).unwrap_or(Null)), ("target_row_resolved", b(identity.is_some())), ("target_token", s(&tok))]));
        }
        for access in &method.body.fields {
            let map = as_obj(access).ok();
            let raw = map.and_then(|m| field(m, "raw")).and_then(num_of).unwrap_or(0) as u32;
            let opcode = map.and_then(|m| field(m, "opcode")).and_then(text_of).unwrap_or("");
            let offset = map.and_then(|m| field(m, "offset")).and_then(num_of).unwrap_or(0);
            let tok = token(raw >> 24, raw & 0x00ff_ffff);
            let (name, declaring, identity) = resolve_field(&facts, raw);
            accesses.push(obj(vec![("field_declaring_type", declaring.as_deref().map(s).unwrap_or(Null)), ("field_name", name.as_deref().map(s).unwrap_or(Null)), ("field_token", s(&tok)), ("il_offset", n(offset as u64)), ("method", s(&method_label(method))), ("method_token", s(&method.token)), ("opcode", s(opcode)), ("target_identity_sha256", identity.as_deref().map(s).unwrap_or(Null)), ("target_row_resolved", b(identity.is_some()))]));
        }
        for (raw, file_off, value) in &method.body.strings { user.entry(*raw).or_insert_with(|| (*file_off, value.clone())); }
        string_issues.extend(method.body.string_issues.iter().cloned());
    }
        let state = if issues.is_empty() { "complete" } else { "partial" };
    let user_state = if string_issues.is_empty() { "complete" } else { "partial" };
    let mut literals = Vec::new();
    for (raw, (file_off, value)) in user { literals.push(obj(vec![("offset", n(file_off as u64)), ("token", s(&token(0x70, raw & 0x00ff_ffff))), ("value", s(&value))])); }
    let mut limitation_text = vec![
        "Metadata tokens are build-local coordinates and are only meaningful with the reported artifact SHA-256 and MVID.".to_string(),
        "CIL instruction anchors are decoded from file-backed method bodies only; no target assembly is loaded or executed.".to_string(),
        "Field constants are file-backed Constant-table declarations, not runtime field values. Parameter and property defaults and enum-name mappings are not decoded.".to_string(),
        "Exported types are reported from ExportedType rows as declared; forwarded types are not resolved in their implementing assemblies.".to_string(),
        "User strings are the #US literals loaded by ldstr in the inspected method bodies, with their own coverage; instruction anchors and normalized CIL digests keep their build-local tokens.".to_string(),
        "Member signatures decode ECMA-335 primitive, class, valuetype, generic instantiation, generic variable, pointer, byref, single-dimension and general array, function pointer including VARARG sentinels, custom modifier, and typed reference forms; type operands keep their encoded TypeDefOrRefOrSpec values and append readable TypeDef/TypeRef names when resolved.".to_string(),
    ];
    if !names.is_empty() { limitation_text.push("Types, fields, methods, call edges, field accesses, and user strings cover only the selected declaring types; coverage describes that selection. Edge targets outside it keep their names but are not described.".into()); }
    let limitations: Vec<Json> = limitation_text.iter().map(|t| s(t)).collect();
    let identity_scope = obj(vec![("requires_artifact_sha256", s(&image.sha)), ("requires_mvid", module_mvid(facts.module.as_ref())), ("token_identity", s("build-local"))]);
    let selection = if names.is_empty() { Null } else { obj(vec![("type_names", arr(names.iter().map(|n| s(n)).collect())), ("unmatched_type_names", arr(unmatched))]) };
    let result = obj(vec![
        ("artifact", artifact_ref(&path, &image.sha, image.bytes.len())),
        ("assembly", facts.assembly.clone().unwrap_or(Null)),
        ("call_edges", arr(calls)),
        ("coverage", obj(vec![("issues", issues_json(&issues, image.rep_cap)), ("state", s(state))])),
        ("exported_types", arr(facts.exported.clone())),
        ("field_accesses", arr(accesses)),
        ("fields", arr(facts.fields.iter().filter(|f| keep(&f.declaring_token)).map(field_json).collect())),
        ("identity_scope", identity_scope),
        ("limitations", arr(limitations.clone())),
        ("member_refs", arr(facts.member_refs.iter().map(ref_json).collect())),
        ("metadata", metadata_summary(Some(meta), if issues.is_empty() { "complete" } else { "partial" }, false)),
        ("method_rows", obj(vec![("count", n(facts.methods.len() as u64)), ("offset", n(0u64)), ("total", n(meta.counts[6] as u64))])),
        ("methods", arr(methods.iter().map(|m| method_json(m)).collect())),
        ("module", facts.module.clone().unwrap_or(Null)),
        ("nesting_read", b(facts.nesting_read)),
        ("selection", selection),
        ("signature_resolution", s("type-names-v2")),
        ("types", arr(selected.iter().map(|t| type_json(t)).collect())),
        ("unresolved_definitions", obj(vec![("method_names_examined", b(true)), ("rows", arr(facts.unresolved.clone()))])),
        ("user_strings", obj(vec![("issues", arr(string_issues.iter().map(|t| s(t)).collect())), ("literals", arr(literals)), ("state", s(user_state))])),
    ]);
    let mut locations = Vec::new();
    locations.push(match facts.module.as_ref().and_then(|m| child(m, "row_offset")).and_then(num_of) { Some(offset) => file_offset_location(offset), None => file_offset_location(0) });
    for method in &methods { if let Some(offset) = method.body.file_offset { locations.push(file_offset_location(offset as i64)); } }
    let record = evidence("inspect_managed_members", path, &image.sha, Some(&image.architecture), parameters, result, limitation_text, locations);
    Ok((record, image.bytes))
}
fn module_mvid(module: Option<&Json>) -> Json { module.and_then(|m| as_obj(m).ok()).and_then(|m| field(m, "mvid")).cloned().unwrap_or(Null) }
fn method_label(method: &MethodRow) -> String { match &method.declaring { Some(t) => format!("{t}.{}", method.name), None => method.name.clone() } }
fn type_json(t: &TypeRow) -> Json {
    obj(vec![("enclosing_type_token", t.enclosing.as_deref().map(s).unwrap_or(Null)), ("extends_token", t.extends.as_deref().map(s).unwrap_or(Null)), ("field_list", obj(vec![("count", n(t.field_count as u64)), ("first_row", t.field_first.map(|v| n(v as u64)).unwrap_or(Null)), ("last_row", t.field_last.map(|v| n(v as u64)).unwrap_or(Null))])), ("flags", n(t.flags as u64)), ("full_name", s(&t.full)), ("method_list", obj(vec![("count", n(t.method_count as u64)), ("first_row", t.method_first.map(|v| n(v as u64)).unwrap_or(Null)), ("last_row", t.method_last.map(|v| n(v as u64)).unwrap_or(Null))])), ("name", s(&t.name)), ("name_sha256", s(&hex_bytes(&t.digest))), ("namespace", s(&t.namespace)), ("row_offset", n(t.row_offset as u64)), ("token", s(&t.token))])
}
fn field_json(f: &FieldRow) -> Json { obj(vec![("constant", f.constant.clone().unwrap_or(Null)), ("declaring_type", f.declaring.as_deref().map(s).unwrap_or(Null)), ("declaring_type_token", f.declaring_token.as_deref().map(s).unwrap_or(Null)), ("flags", n(f.flags as u64)), ("name", s(&f.name)), ("row_offset", n(f.row_offset as u64)), ("signature", sig_json(&f.signature)), ("token", s(&f.token))]) }
fn attach_constants(bytes: &[u8], meta: &Meta, fields: &mut [FieldRow], accounted: &mut usize, rep_cap: usize, issues: &mut Vec<Issue>, deadline: std::time::Instant) {
    let coded = coded_width(2, &coded_tables("HasConstant").1, &meta.counts);
    let mut grouped: BTreeMap<u32, Vec<Json>> = BTreeMap::new();
    let mut blobs: BTreeMap<u32, (u8, u8, u32)> = BTreeMap::new();
    for row in 1..=meta.counts[11] {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 64, rep_cap, issues) { break; }
        let Some(at) = row_at(meta, 11, row) else { break; };
        let type_code = bytes.get(at).copied().unwrap_or(0);
        let padding = bytes.get(at + 1).copied().unwrap_or(0);
        let parent_raw = read_index(bytes, at + 2, coded).unwrap_or(0);
        let blob_index = read_index(bytes, at + 2 + coded, meta.blob_ix).unwrap_or(0);
        let declaration = obj(vec![("blob_index", n(blob_index as u64)), ("padding", n(padding as u64)), ("row_offset", n(at as u64)), ("type_code", n(type_code as u64))]);
        match decode_coded(parent_raw, "HasConstant", &meta.counts) {
            Coded::Valid { table: 4, row: field_row, .. } => {
                grouped.entry(field_row).or_default().push(declaration);
                blobs.entry(field_row).or_insert((type_code, padding, blob_index));
            }
            Coded::Valid { .. } => {}
            _ => issues.push(issue("invalid-row", "metadata.Constant", Some(at), "Constant parent is null or outside its table.")),
        }
    }
    for field in fields.iter_mut() {
        let row = u32::from_str_radix(field.token.trim_start_matches("0x"), 16).unwrap_or(0) & 0x00ff_ffff;
        let rows = grouped.remove(&row).unwrap_or_default();
        let has_default = field.flags & 0x8000 != 0;
        if rows.is_empty() && !has_default { continue; }
        let mut element_type = Null;
        let mut raw_hex = Null;
        let mut value = Null;
        let mut limitation = Null;
        let mut state = "unavailable";
        let scope = format!("metadata.Constant:{}", field.token);
        if !has_default || rows.len() != 1 { limitation = s("A field default requires HasDefault and exactly one Constant row."); }
        else if let Some((type_code, padding, blob_index)) = blobs.remove(&row) {
            if padding != 0 { limitation = s("Constant row padding must be zero."); }
            else {
                match heap_blob(bytes, meta, blob_index) {
                    Ok(blob) => {
                        raw_hex = s(&hex_bytes(blob));
                        if let Some(name) = constant_type_name(type_code) { element_type = s(name); }
                        match decode_constant_value(type_code, blob) {
                            Ok(decoded) => { value = decoded; state = "decoded"; }
                            Err(detail) => { issues.push(issue("invalid-blob", &scope, Some(field.row_offset), &detail)); limitation = s(&detail); }
                        }
                    }
                    Err(detail) => { issues.push(issue("invalid-blob", &scope, Some(field.row_offset), &detail)); limitation = s(&detail); }
                }
            }
        }
        field.constant = Some(obj(vec![("declarations", arr(rows)), ("element_type", element_type), ("limitation", limitation), ("raw_hex", raw_hex), ("state", s(state)), ("value", value)]));
    }
}
fn constant_type_name(code: u8) -> Option<&'static str> {
    match code {
        0x02 => Some("boolean"), 0x03 => Some("char"), 0x04 => Some("i1"), 0x05 => Some("u1"), 0x06 => Some("i2"), 0x07 => Some("u2"),
        0x08 => Some("i4"), 0x09 => Some("u4"), 0x0a => Some("i8"), 0x0b => Some("u8"), 0x0c => Some("r4"), 0x0d => Some("r8"), 0x0e => Some("string"), 0x12 => Some("class"),
        _ => None,
    }
}
fn decode_constant_value(code: u8, blob: &[u8]) -> std::result::Result<Json, String> {
    let width = match code {
        0x02 | 0x04 | 0x05 => Some(1),
        0x03 | 0x06 | 0x07 => Some(2),
        0x08 | 0x09 | 0x0c | 0x12 => Some(4),
        0x0a | 0x0b | 0x0d => Some(8),
        0x0e => None,
        _ => return Err(format!("Unsupported Constant element type 0x{code:x}.")),
    };
    let name = constant_type_name(code).unwrap_or("value");
    if let Some(width) = width { if blob.len() != width { return Err(format!("Constant {name} has an invalid encoded byte length.")); } }
    else if blob.len() % 2 != 0 { return Err(format!("Constant {name} has an invalid encoded byte length.")); }
    let value = match code {
        0x02 => { let v = blob[0]; if v > 1 { return Err("Boolean Constant must encode zero or one.".into()); } Bool(v == 1) }
        0x03 => { let unit = u16::from_le_bytes([blob[0], blob[1]]); s(&String::from_utf16_lossy(&[unit])) }
        0x04 => Num((blob[0] as i8).to_string()),
        0x05 => Num(blob[0].to_string()),
        0x06 => Num(i16::from_le_bytes([blob[0], blob[1]]).to_string()),
        0x07 => Num(u16::from_le_bytes([blob[0], blob[1]]).to_string()),
        0x08 => Num(i32::from_le_bytes(blob.try_into().unwrap()).to_string()),
        0x09 => Num(u32::from_le_bytes(blob.try_into().unwrap()).to_string()),
        0x0a => s(&i64::from_le_bytes(blob.try_into().unwrap()).to_string()),
        0x0b => s(&u64::from_le_bytes(blob.try_into().unwrap()).to_string()),
        0x0c | 0x0d => return Err(format!("Constant {name} float decoding is not admitted by this reader.")),
        0x0e => { let units: Vec<u16> = blob.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect(); s(&String::from_utf16_lossy(&units)) }
        0x12 => { if u32::from_le_bytes(blob.try_into().unwrap()) != 0 { return Err("Class Constant must encode a four-byte null reference.".into()); } Null }
        _ => return Err(format!("Unsupported Constant element type 0x{code:x}.")),
    };
    Ok(value)
}
fn method_json(m: &MethodRow) -> Json { obj(vec![("body", body_json(&m.body)), ("declaring_type", m.declaring.as_deref().map(s).unwrap_or(Null)), ("declaring_type_token", m.declaring_token.as_deref().map(s).unwrap_or(Null)), ("flags", n(m.flags as u64)), ("impl_flags", n(m.impl_flags as u64)), ("name", s(&m.name)), ("row_offset", n(m.row_offset as u64)), ("rva", n(m.rva as u64)), ("signature", sig_json(&m.signature)), ("token", s(&m.token))]) }
fn ref_json(r: &RefRow) -> Json { obj(vec![("name", s(&r.name)), ("parent_name", r.parent_name.as_deref().map(s).unwrap_or(Null)), ("parent_token", r.parent_token.as_deref().map(s).unwrap_or(Null)), ("row_offset", n(r.row_offset as u64)), ("signature", sig_json(&r.signature)), ("token", s(&r.token))]) }
fn resolve_target(
    facts: &Facts, raw: u32, selected: &impl Fn(&Option<String>) -> bool,
) -> (&'static str, Option<String>, Option<String>, Option<String>) {
    let row = raw & 0x00ff_ffff;
    match raw >> 24 {
        0x06 => {
            let method = facts.methods.iter().find(|method| method.token == token(6, row));
            let identity = method.filter(|method| selected(&method.declaring_token)).and_then(|method| {
                let declaring = method.declaring_token.as_ref()?;
                let ty = facts.types.iter().find(|ty| ty.token == *declaring)?;
                nominal_identity(&method.name, Some(&ty.digest), &method.signature)
            });
            ("method-def", method.map(|method| method.name.clone()), method.and_then(|method| method.declaring.clone()), identity)
        }
        0x0a => { let r = facts.member_refs.iter().find(|m| m.token == token(10, row)); ("member-ref", r.map(|m| m.name.clone()), r.and_then(|m| m.parent_name.clone()), r.and_then(|m| m.identity.clone())) }
        0x2b => { let spec = facts.specs.iter().find(|m| m.token == token(43, row)); ("method-spec", spec.and_then(|m| m.name.clone()), spec.and_then(|m| m.declaring.clone()), spec.and_then(|m| m.identity.clone())) }
        _ => ("unknown", None, None, None),
    }
}
fn resolve_field(facts: &Facts, raw: u32) -> (Option<String>, Option<String>, Option<String>) {
    let row = raw & 0x00ff_ffff;
    if raw >> 24 == 0x04 {
        let f = facts.fields.iter().find(|f| f.token == token(4, row));
        let id = f.and_then(|f| nominal_identity(&f.name, f.declaring_token.as_ref().and_then(|t| facts.types.iter().find(|ty| ty.token == *t)).map(|t| t.digest.as_slice()), &f.signature));
        return (f.map(|f| f.name.clone()), f.and_then(|f| f.declaring.clone()), id);
    }
    if raw >> 24 == 0x0a {
        let r = facts.member_refs.iter().find(|m| m.token == token(10, row));
        return (r.map(|m| m.name.clone()), r.and_then(|m| m.parent_name.clone()), r.and_then(|m| m.identity.clone()));
    }
    (None, None, None)
}

fn pinvoke_flags(flags: u16) -> (&'static str, &'static str, &'static str, &'static str) {
    let charset = match flags & 0x6 { 0 => "not-specified", 2 => "ansi", 4 => "unicode", 6 => "auto", _ => "unknown" };
    let call = match flags & 0x700 { 0 => "not-specified", 0x100 => "winapi", 0x200 => "cdecl", 0x300 => "stdcall", 0x400 => "thiscall", 0x500 => "fastcall", _ => "unknown" };
    let fit = match flags & 0x30 { 0 => "assembly-default", 0x10 => "enabled", 0x20 => "disabled", _ => "unknown" };
    let throw = match flags & 0x3000 { 0 => "assembly-default", 0x1000 => "enabled", 0x2000 => "disabled", _ => "unknown" };
    (charset, call, fit, throw)
}

fn charge_row(accounted: &mut usize, cost: usize, cap: usize, issues: &mut Vec<Issue>) -> bool {
    if cost == 0 || accounted.saturating_add(cost) > cap {
        if !issues.last().map(|item| item.limit).unwrap_or(false) {
            issues.push(issue("resource-limit", "metadata.representation", None, "Metadata representation budget was reached; later rows were not emitted"));
            issues.last_mut().unwrap().limit = true;
        }
        false
    } else {
        *accounted = accounted.saturating_add(cost);
        true
    }
}
pub(super) fn inspect_boundaries(
    path: &str, bytes: Vec<u8>, rep: usize, parameters: Json,
) -> std::result::Result<Json, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_ANALYSIS_MS);
    let image = load_image(path, bytes, rep)?;
    let Some(meta) = image.meta.as_ref() else { return Err(image.issues.first().map(|i| i.detail.clone()).unwrap_or_else(|| "CLI metadata was not admitted".into())); };
    let facts = collect(&image.bytes, meta, &image.sections, image.rep_cap, resource_dir(&image), deadline);
    let mut issues = image.issues.clone();
    issues.extend(facts.issues.clone());
    let mut accounted = facts.accounted;
    let rep_cap = image.rep_cap;
    let mut unused_names = Vec::new();
    let modules = span_rows(meta.counts[26], 128, &mut accounted, rep_cap, &mut issues, &mut unused_names, deadline, |row, accounted, cap, issues, _unresolved, deadline| {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 128, cap, issues) { return None; }
        let Some(at) = row_at(meta, 26, row) else { return None; };
        let name = noted_string(&image.bytes, meta, read_index(&image.bytes, at, meta.string_ix).unwrap_or(0), issues, &format!("metadata.ModuleRef:{}", token(26, row)), Some(at), accounted, cap);
        Some(obj(vec![("name", s(&name)), ("row_offset", n(at as u64)), ("token", s(&token(26, row)))]))
    });
    let mf_w = coded_width(1, &coded_tables("MemberForwarded").1, &meta.counts);
    let mod_w = index_width(&meta.counts, &[26]);
    let import_rows = span_rows(meta.counts[28], 128, &mut accounted, rep_cap, &mut issues, &mut unused_names, deadline, |row, accounted, cap, issues, _unresolved, deadline| {
        if deadline_reached(deadline, issues) || !charge_row(accounted, 128, cap, issues) { return None; }
        let Some(at) = row_at(meta, 28, row) else { return None; };
        let flags = u16_at(&image.bytes, at).unwrap_or(0);
        let member_raw = read_index(&image.bytes, at+2, mf_w).unwrap_or(0);
        let mut cursor = at + 2 + mf_w;
        let import_name = noted_string(&image.bytes, meta, read_index(&image.bytes, cursor, meta.string_ix).unwrap_or(0), issues, &format!("metadata.ImplMap:{}", token(28, row)), Some(at), accounted, cap);
        cursor += meta.string_ix;
        let scope_row = read_index(&image.bytes, cursor, mod_w).unwrap_or(0);
        let (member_token, member_kind, member_name, forwarded) = match decode_coded(member_raw, "MemberForwarded", &meta.counts) {
            Coded::Valid { table: 6, token, .. } => { let name = facts.methods.iter().find(|m| m.token == token).map(|m| m.name.clone()); (Some(token), "method", name, true) }
            Coded::Valid { table: 4, token, .. } => { let name = facts.fields.iter().find(|f| f.token == token).map(|f| f.name.clone()); (Some(token), "field", name, false) }
            Coded::Valid { token, .. } => (Some(token), "unknown", None, false),
            _ => (None, "unknown", None, false),
        };
        let scope_token = if scope_row == 0 { None } else { Some(token(26, scope_row)) };
        let scope_name = modules.iter().find_map(|m| as_obj(m).ok().and_then(|map| if text_of(field(map, "token")?)? == scope_token.as_deref().unwrap_or("") { text_of(field(map, "name")?).map(|s| s.to_string()) } else { None }));
        let (charset, call, fit, throw) = pinvoke_flags(flags);
        let row = obj(vec![("best_fit", s(fit)), ("call_convention", s(call)), ("char_set", s(charset)), ("import_name", s(&import_name)), ("import_scope_name", scope_name.as_deref().map(s).unwrap_or(Null)), ("import_scope_token", scope_token.as_deref().map(s).unwrap_or(Null)), ("mapping_flags", n(flags as u64)), ("mapping_flags_hex", s(&hex4(flags))), ("member_kind", s(member_kind)), ("member_name", member_name.as_deref().map(s).unwrap_or(Null)), ("member_token", member_token.clone().as_deref().map(s).unwrap_or(Null)), ("no_mangle", b(flags & 1 != 0)), ("row_offset", n(at as u64)), ("supports_last_error", b(flags & 0x40 != 0)), ("throw_on_unmappable_char", s(throw)), ("token", s(&token(28, row))), ("verification", s("managed-declaration-only"))]);
        Some((row, if forwarded { member_token } else { None }))
    });
    let mut imports = Vec::new();
    let mut pinvoke_tokens = Vec::new();
    for (row, forwarded) in import_rows {
        if let Some(token) = forwarded { pinvoke_tokens.push(token); }
        imports.push(row);
    }
    let mut natives = Vec::new();
    for method in &facts.methods {
        if deadline_reached(deadline, &mut issues) { break; }
        let declared = pinvoke_tokens.iter().any(|t| t == &method.token) || method.pinvoke;
        if !declared && !method.internal && method.code_type == "il" && method.managed_kind == "managed" { continue; }
        let boundary = if declared { "pinvoke" } else if method.code_type == "native" { "native-body" } else if method.code_type == "runtime" || method.internal { "runtime-provided" } else if method.managed_kind == "unmanaged" { "unmanaged-method" } else { "mixed-or-unknown" };
        natives.push(obj(vec![("body_interpretation", s(if method.rva == 0 { "not-file-backed" } else { "native-or-runtime" })), ("boundary_kind", s(boundary)), ("code_type", s(&method.code_type)), ("flags", n(method.flags as u64)), ("impl_flags", n(method.impl_flags as u64)), ("managed_kind", s(&method.managed_kind)), ("name", s(&method.name)), ("pinvoke_declared", b(declared)), ("row_offset", n(method.row_offset as u64)), ("rva", n(method.rva as u64)), ("token", s(&method.token))]));
    }
    let cli_native = image.cli.as_ref().map(|cli| obj(vec![("il_only", b(cli.flags & 1 != 0)), ("managed_native_header_rva", n(cli.native_rva as u64)), ("managed_native_header_size", n(cli.native_size as u64)), ("native_entry_point", b(cli.flags & 0x10 != 0)), ("ready_to_run_signature", b(cli.ready)), ("requires_32bit", b(bit32(cli.flags) == "required")), ("strong_name_signed", b(cli.flags & 8 != 0))]));
    let state = if issues.is_empty() { "complete" } else { "partial" };
    let limitations = vec![
        "P/Invoke rows prove managed import declarations only; this inspection does not verify that a native library, export, thunk, or provider-qualified function exists.".to_string(),
        "Managed metadata tokens are build-local coordinates and are only meaningful with the reported artifact SHA-256 and MVID.".to_string(),
        "ReadyToRun, NativeAOT, C++/CLI, and IL2CPP native semantics require separately selected native-provider evidence; this tool does not translate managed tokens into native addresses.".to_string(),
    ];
    let result = obj(vec![
        ("artifact", artifact_ref(&path, &image.sha, image.bytes.len())),
        ("cli_native", cli_native.unwrap_or(Null)),
        ("coverage", obj(vec![("issues", issues_json(&issues, image.rep_cap)), ("state", s(state))])),
        ("identity_scope", obj(vec![("requires_artifact_sha256", s(&image.sha)), ("requires_mvid", module_mvid(facts.module.as_ref())), ("token_identity", s("build-local"))])),
        ("limitations", arr(limitations.iter().map(|t| s(t)).collect())),
        ("metadata", metadata_summary(Some(meta), if issues.is_empty() { "complete" } else { "partial" }, false)),
        ("module", facts.module.clone().unwrap_or(Null)),
        ("module_refs", arr(modules)),
        ("native_implementations", arr(natives.clone())),
        ("pinvoke_imports", arr(imports.clone())),
        ("summary", obj(vec![("mixed_mode_or_native_header", image.cli.as_ref().map(|cli| b((cli.flags & 1 == 0 && !cli.ready) || (cli.native_rva != 0 && cli.native_size != 0))).unwrap_or(Null)), ("module_ref_count", n(meta.counts[26] as u64)), ("native_implementation_count", n(natives.len() as u64)), ("pinvoke_import_count", n(imports.len() as u64)), ("ready_to_run", image.cli.as_ref().map(|c| b(c.ready)).unwrap_or(Null))])),
    ]);
    let mut locations = Vec::new();
    locations.push(match facts.module.as_ref().and_then(|m| child(m, "row_offset")).and_then(num_of) { Some(offset) => file_offset_location(offset), None => file_offset_location(0) });
    for import in &imports { if let Some(offset) = child(import, "row_offset").and_then(num_of) { locations.push(file_offset_location(offset)); } }
    Ok(evidence("inspect_managed_native_boundaries", path, &image.sha, Some(&image.architecture), parameters, result, limitations, locations))
}

fn child<'a>(value: &'a Json, key: &str) -> Option<&'a Json> { as_obj(value).ok().and_then(|m| field(m, key)) }
fn require_members<'a>(value: &'a Json, label: &str) -> std::result::Result<&'a Json, String> {
    authenticate(value, "inspect_managed_members", label)?;
    child(value, "normalized_result").ok_or_else(|| format!("{label} is missing normalized_result"))
}

fn compare_members(args: &Json) -> std::result::Result<Json, String> {
    let map = as_obj(args)?;
    for key in map.keys() { if key != "left" && key != "right" { return Err(format!("Unknown field {key}")); } }
    let left = resolve_evidence(field(map, "left").ok_or("Missing left")?)?;
    let right = resolve_evidence(field(map, "right").ok_or("Missing right")?)?;
    let left_id = text_of(child(&left, "evidence_id").ok_or("left evidence_id")?).unwrap_or("");
    let right_id = text_of(child(&right, "evidence_id").ok_or("right evidence_id")?).unwrap_or("");
    if left_id == right_id { return Err("Managed member Evidence must be distinct".into()); }
    let left_r = require_members(&left, "left")?;
    let right_r = require_members(&right, "right")?;
    let methods = compare_rows(left_r, right_r, "methods", true);
    let fields = compare_rows(left_r, right_r, "fields", false);
    let mut summary = BTreeMap::from([("added".into(), 0u64), ("changed".into(), 0), ("removed".into(), 0), ("unchanged".into(), 0), ("unknown".into(), 0)]);
    let mut matching = BTreeMap::from([("ambiguous".into(), 0u64), ("exact_il_signature".into(), 0), ("exact_signature".into(), 0), ("field_signature".into(), 0), ("structural_method_shape".into(), 0), ("unmatched".into(), 0)]);
    for item in methods.iter().chain(fields.iter()) {
        let status = text_of(child(item, "status").unwrap_or(&Null)).unwrap_or("unknown");
        *summary.entry(status.into()).or_insert(0) += 1;
        let basis = text_of(child(child(item, "match").unwrap_or(&Null), "basis").unwrap_or(&Null)).unwrap_or("none");
        let key = match basis { "exact-il-signature" => "exact_il_signature", "exact-signature" => "exact_signature", "field-signature" => "field_signature", "structural-method-shape" => "structural_method_shape", "none" => "unmatched", _ => "ambiguous" };
        *matching.entry(key.into()).or_insert(0) += 1;
    }
    let left_state = text_of(child(child(left_r, "coverage").unwrap_or(&Null), "state").unwrap_or(&Null)).unwrap_or("unknown");
    let right_state = text_of(child(child(right_r, "coverage").unwrap_or(&Null), "state").unwrap_or(&Null)).unwrap_or("unknown");
    let coverage_status = if left_state == "complete" && right_state == "complete" { "complete-within-inputs" } else if left_state == "unavailable" || right_state == "unavailable" { "unknown" } else { "partial" };
    let links = arr(vec![s(left_id), s(right_id)]);
    let limitations = vec!["Names alone do not establish correspondence. A unique decoded type, name, and signature can match, and a unique cross-name structural signature can match when it does not consume an unpaired type and name counterpart. Matched methods compare resolved signatures, normalized CIL, aligned call-site shapes, and observed target names; missing or unaligned facts stay unknown. Tokens stay local to each artifact.".to_string()];
    let mut result = obj(vec![
        ("algorithm", obj(vec![("name", s("rea-managed-member-comparison")), ("name_matching", s("exact-or-structural-signature")), ("token_identity", s("build-local"))])),
        ("coverage", obj(vec![("left_status", s(left_state)), ("right_status", s(right_state)), ("status", s(coverage_status))])),
        ("evidence_links", links.clone()), ("fields", arr(fields)), ("left", side_manifest(&left, left_r)), ("limitations", arr(limitations.iter().map(|t| s(t)).collect())),
        ("matching", map_obj(matching.into_iter().map(|(k, v)| (k, n(v))).collect())), ("methods", arr(methods)), ("right", side_manifest(&right, right_r)),
        ("summary", map_obj(summary.into_iter().map(|(k, v)| (k, n(v))).collect())),
    ]);
    let id = format!("mmc_{}", sha256_hex(result.string().as_bytes()));
    if let Obj(map) = &mut result { map.insert("comparison_id".into(), s(&id)); }
    Ok(evidence("compare_managed_members", "", child(child(left_r, "artifact").unwrap_or(&Null), "sha256").and_then(text_of).unwrap_or("0"), None, parameters_of(args), result, limitations, path_locations("")))
}
fn side_manifest(evidence: &Json, result: &Json) -> Json {
    let methods = child(result, "methods").and_then(|v| v.array().ok()).map(|v| v.len()).unwrap_or(0);
    let fields = child(result, "fields").and_then(|v| v.array().ok()).map(|v| v.len()).unwrap_or(0);
    obj(vec![("artifact_sha256", child(child(result, "artifact").unwrap_or(&Null), "sha256").cloned().unwrap_or(s(""))), ("evidence_id", child(evidence, "evidence_id").cloned().unwrap_or(s(""))), ("fields_total", n(fields as u64)), ("metadata_status", child(child(result, "metadata").unwrap_or(&Null), "status").cloned().unwrap_or(s("unknown"))), ("methods_total", n(methods as u64)), ("module_name", child(child(result, "module").unwrap_or(&Null), "name").cloned().unwrap_or(Null)), ("mvid", module_mvid(child(result, "module"))), ("resource_limits", arr(vec![]))])
}
fn member_key(item: &Json, with_il: bool) -> Option<String> {
    let signature = child(item, "signature")?;
    if text_of(child(signature, "parse_status")?) != Some("decoded") { return None; }
    let sig = text_of(child(signature, "raw_sha256")?)?;
    if sig.is_empty() { return None; }
    let name = text_of(child(item, "name")?)?;
    if name.is_empty() { return None; }
    let declaring = text_of(child(item, "declaring_type")?)?;
    if declaring.is_empty() { return None; }
    let il = if with_il { text_of(child(child(item, "body").unwrap_or(&Null), "normalized_il_sha256").unwrap_or(&Null)).unwrap_or("") } else { "" };
    Some(format!("{declaring}\0{name}\0{sig}\0{il}"))
}
fn identity_json(item: &Json, with_il: bool) -> Json {
    obj(vec![("declaring_type", child(item, "declaring_type").cloned().unwrap_or(Null)), ("name", child(item, "name").cloned().unwrap_or(s(""))), ("normalized_il_sha256", if with_il { child(child(item, "body").unwrap_or(&Null), "normalized_il_sha256").cloned().unwrap_or(Null) } else { Null }), ("signature_sha256", child(child(item, "signature").unwrap_or(&Null), "raw_sha256").cloned().unwrap_or(s(""))), ("token", child(item, "token").cloned().unwrap_or(s("0x00000000")))])
}
fn nonempty<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    text_of(child(value, key).unwrap_or(&Null)).filter(|text| !text.is_empty())
}
fn resolved_of(item: &Json) -> Option<&str> { nonempty(child(item, "signature").unwrap_or(&Null), "resolved_sha256") }
fn il_of(item: &Json) -> Option<&str> { nonempty(child(item, "body").unwrap_or(&Null), "normalized_il_sha256") }
fn type_name_of(item: &Json) -> Option<(String, String)> {
    Some((nonempty(item, "declaring_type")?.to_string(), nonempty(item, "name")?.to_string()))
}
fn structural_key(item: &Json) -> Option<String> {
    let signature = child(item, "signature")?;
    if text_of(child(signature, "parse_status")?) != Some("decoded") { return None; }
    let raw = nonempty(signature, "raw_sha256")?;
    let resolved = nonempty(signature, "resolved_sha256").unwrap_or("");
    Some(format!("{raw}\0{resolved}"))
}
struct Site { offset: i64, opcode: String, target: String, declaring: String }
fn push_site(sites: &mut Vec<Site>, item: &Json) {
    let offset = child(item, "il_offset").or_else(|| child(item, "offset")).and_then(num_of).unwrap_or(0);
    let opcode = text_of(child(item, "opcode").unwrap_or(&Null)).unwrap_or("call").to_string();
    let target = text_of(child(item, "target_name").unwrap_or(&Null)).or_else(|| text_of(child(item, "name").unwrap_or(&Null))).unwrap_or("").to_string();
    let declaring = text_of(child(item, "target_declaring_type").unwrap_or(&Null)).unwrap_or("").to_string();
    sites.push(Site { offset, opcode, target, declaring });
}
fn method_sites(result: &Json, method: &Json) -> Option<Vec<Site>> {
    let mut sites = Vec::new();
    let mut present = false;
    let token = text_of(child(method, "token").unwrap_or(&Null)).unwrap_or("");
    if let Some(edges) = child(result, "call_edges").and_then(|value| value.array().ok()) {
        present = true;
        for edge in edges {
            let caller = text_of(child(edge, "caller_token").unwrap_or(&Null)).unwrap_or("");
            if !caller.is_empty() && caller == token { push_site(&mut sites, edge); }
        }
    }
    for key in ["call_sites", "calls", "observed_calls"] {
        if let Some(items) = child(method, key).and_then(|value| value.array().ok()) {
            present = true;
            for item in items {
                if let Some(text) = text_of(item) { sites.push(Site { offset: sites.len() as i64, opcode: "call".into(), target: text.to_string(), declaring: String::new() }); }
                else { push_site(&mut sites, item); }
            }
        }
    }
    if let Some(items) = child(child(method, "body").unwrap_or(&Null), "calls").and_then(|value| value.array().ok()) {
        present = true;
        for item in items { push_site(&mut sites, item); }
    }
    if let Some(names) = child(method, "observed_target_names").and_then(|value| value.array().ok()) {
        present = true;
        for (index, name) in names.iter().enumerate() {
            sites.push(Site { offset: index as i64, opcode: "call".into(), target: text_of(name).unwrap_or("").to_string(), declaring: String::new() });
        }
    }
    if !present { return None; }
    sites.sort_by(|left, right| (left.offset, &left.opcode, &left.target, &left.declaring).cmp(&(right.offset, &right.opcode, &right.target, &right.declaring)));
    Some(sites)
}
enum FactRel { Equal, Differ, Missing, Unaligned }
fn site_relation(left: Option<&[Site]>, right: Option<&[Site]>) -> FactRel {
    match (left, right) {
        (None, None) => FactRel::Equal,
        (None, Some(_)) | (Some(_), None) => FactRel::Missing,
        (Some(left), Some(right)) => {
            if left.len() != right.len() { return FactRel::Unaligned; }
            let mut targets = false;
            for (left_site, right_site) in left.iter().zip(right) {
                if left_site.offset != right_site.offset || left_site.opcode != right_site.opcode { return FactRel::Unaligned; }
                if left_site.target != right_site.target || left_site.declaring != right_site.declaring { targets = true; }
            }
            if targets { FactRel::Differ } else { FactRel::Equal }
        }
    }
}
fn counterpart_open(item: &Json, other: &[Json], used: &[bool]) -> bool {
    let Some(key) = type_name_of(item) else { return false; };
    other.iter().enumerate().any(|(index, row)| !used[index] && type_name_of(row).as_ref() == Some(&key))
}
fn pair_status(left_item: &Json, right_item: &Json, left_result: &Json, right_result: &Json, methods: bool, structural: bool) -> (&'static str, &'static str, &'static str) {
    let resolved = match (resolved_of(left_item), resolved_of(right_item)) {
        (Some(left), Some(right)) if left == right => FactRel::Equal,
        (Some(_), Some(_)) => FactRel::Differ,
        _ => FactRel::Missing,
    };
    if !methods {
        return match resolved {
            FactRel::Equal => ("unchanged", "field-signature", "exact"),
            FactRel::Differ => ("changed", "field-signature", "exact"),
            _ => ("unknown", "field-signature", "unknown"),
        };
    }
    let left_il = il_of(left_item);
    let right_il = il_of(right_item);
    let left_sites = method_sites(left_result, left_item);
    let right_sites = method_sites(right_result, right_item);
    let sites = site_relation(left_sites.as_deref(), right_sites.as_deref());
    let basis = if structural { "structural-method-shape" } else if left_il.is_some() && left_il == right_il && matches!(resolved, FactRel::Equal) && matches!(sites, FactRel::Equal) { "exact-il-signature" } else { "exact-signature" };
    if matches!(resolved, FactRel::Missing) || matches!(sites, FactRel::Missing | FactRel::Unaligned) || left_il.is_none() || right_il.is_none() {
        return ("unknown", basis, "unknown");
    }
    if left_il != right_il || matches!(resolved, FactRel::Differ) || matches!(sites, FactRel::Differ) {
        ("changed", if structural { "structural-method-shape" } else { "exact-signature" }, "exact")
    } else {
        ("unchanged", basis, "exact")
    }
}
fn compare_rows(left: &Json, right: &Json, key: &str, methods: bool) -> Vec<Json> {
    let empty = Vec::new();
    let left_rows = child(left, key).and_then(|v| v.array().ok()).unwrap_or(&empty);
    let right_rows = child(right, key).and_then(|v| v.array().ok()).unwrap_or(&empty);
    let mut used_right = vec![false; right_rows.len()];
    let mut used_left = vec![false; left_rows.len()];
    let mut out = Vec::new();
    let mut deferred = Vec::new();
    for (li, left_item) in left_rows.iter().enumerate() {
        let key_text = member_key(left_item, false);
        if key_text.is_none() {
            used_left[li] = true;
            out.push(comparison_item(methods, "unknown", "none", "unknown", Some(left_item), None));
            continue;
        }
        let mut hits = Vec::new();
        for (i, right_item) in right_rows.iter().enumerate() {
            if !used_right[i] && member_key(right_item, false) == key_text { hits.push(i); }
        }
        if hits.len() == 1 {
            let right_item = &right_rows[hits[0]];
            used_right[hits[0]] = true;
            used_left[li] = true;
            let (status, basis, confidence) = pair_status(left_item, right_item, left, right, methods, false);
            out.push(comparison_item(methods, status, basis, confidence, Some(left_item), Some(right_item)));
        } else if hits.len() > 1 {
            used_left[li] = true;
            for index in &hits { used_right[*index] = true; }
            out.push(comparison_item(methods, "unknown", "none", "unknown", Some(left_item), None));
            for index in &hits { out.push(comparison_item(methods, "unknown", "none", "unknown", None, Some(&right_rows[*index]))); }
        } else if methods {
            deferred.push(li);
        } else {
            used_left[li] = true;
            out.push(comparison_item(methods, "removed", "none", "unknown", Some(left_item), None));
        }
    }
    if methods {
        let mut left_eligible = Vec::new();
        for li in &deferred {
            let item = &left_rows[*li];
            if counterpart_open(item, right_rows, &used_right) { continue; }
            if let Some(shape) = structural_key(item) { left_eligible.push((*li, shape)); }
        }
        let mut right_eligible = Vec::new();
        for (i, item) in right_rows.iter().enumerate() {
            if used_right[i] || counterpart_open(item, left_rows, &used_left) { continue; }
            if let Some(shape) = structural_key(item) { right_eligible.push((i, shape)); }
        }
        let mut shapes = BTreeMap::<String, ()>::new();
        for (_, shape) in left_eligible.iter().chain(right_eligible.iter()) { shapes.insert(shape.clone(), ()); }
        for shape in shapes.keys() {
            let left_hits: Vec<usize> = left_eligible.iter().filter(|(_, other)| other == shape).map(|(index, _)| *index).collect();
            let right_hits: Vec<usize> = right_eligible.iter().filter(|(_, other)| other == shape).map(|(index, _)| *index).collect();
            if left_hits.len() == 1 && right_hits.len() == 1 {
                let li = left_hits[0];
                let ri = right_hits[0];
                used_left[li] = true;
                used_right[ri] = true;
                let (status, basis, confidence) = pair_status(&left_rows[li], &right_rows[ri], left, right, true, true);
                out.push(comparison_item(methods, status, basis, confidence, Some(&left_rows[li]), Some(&right_rows[ri])));
            } else if !left_hits.is_empty() && !right_hits.is_empty() && (left_hits.len() > 1 || right_hits.len() > 1) {
                for index in &left_hits { used_left[*index] = true; out.push(comparison_item(methods, "unknown", "none", "unknown", Some(&left_rows[*index]), None)); }
                for index in &right_hits { used_right[*index] = true; out.push(comparison_item(methods, "unknown", "none", "unknown", None, Some(&right_rows[*index]))); }
            }
        }
    }
    for (li, left_item) in left_rows.iter().enumerate() {
        if used_left[li] { continue; }
        if member_key(left_item, false).is_none() { out.push(comparison_item(methods, "unknown", "none", "unknown", Some(left_item), None)); }
        else { out.push(comparison_item(methods, "removed", "none", "unknown", Some(left_item), None)); }
    }
    for (i, right_item) in right_rows.iter().enumerate() {
        if used_right[i] { continue; }
        if member_key(right_item, false).is_none() { out.push(comparison_item(methods, "unknown", "none", "unknown", None, Some(right_item))); }
        else { out.push(comparison_item(methods, "added", "none", "unknown", None, Some(right_item))); }
    }
    out
}
fn comparison_item(methods: bool, status: &str, basis: &str, confidence: &str, left: Option<&Json>, right: Option<&Json>) -> Json {
    let matched = basis != "none" && left.is_some() && right.is_some();
    let match_obj = if matched { obj(vec![("basis", s(basis)), ("candidate_left_tokens", arr(vec![])), ("candidate_right_tokens", arr(vec![])), ("confidence", s(confidence)), ("status", s("matched"))]) } else { obj(vec![("basis", s("none")), ("candidate_left_tokens", arr(vec![])), ("candidate_right_tokens", arr(vec![])), ("confidence", s("unknown")), ("status", s("unmatched"))]) };
    let mut item = obj(vec![("evidence_links", arr(vec![s(&"ev_".to_string()), s("")])), ("left", left.map(|v| identity_of(v, methods)).unwrap_or(Null)), ("limitations", arr(vec![])), ("match", match_obj), ("right", right.map(|v| identity_of(v, methods)).unwrap_or(Null)), ("status", s(status))]);
    if methods { if let Obj(map) = &mut item { map.insert("dimensions".into(), arr(vec![s("metadata"), s("signature"), s(if status == "unchanged" { "cil" } else { "availability" })])); } }
    let id_prefix = if methods { "mmc_method" } else { "mmc_field" };
    let id = format!("{id_prefix}_{}", sha256_hex(item.string().as_bytes()));
    if let Obj(map) = &mut item { map.insert("item_id".into(), s(&id)); map.insert("evidence_links".into(), arr(vec![])); }
    item
}
fn identity_of(item: &Json, methods: bool) -> Json {
    let mut fields = vec![("declaring_type", child(item, "declaring_type").cloned().unwrap_or(Null)), ("name", child(item, "name").cloned().unwrap_or(s(""))), ("signature_sha256", child(child(item, "signature").unwrap_or(&Null), "raw_sha256").cloned().unwrap_or(s(""))), ("token", child(item, "token").cloned().unwrap_or(s("0x00000000")))];
    if methods { fields.push(("normalized_il_sha256", child(child(item, "body").unwrap_or(&Null), "normalized_il_sha256").cloned().unwrap_or(Null))); }
    obj(fields)
}

fn verify_boundaries(args: &Json) -> std::result::Result<Json, String> {
    let map = as_obj(args)?;
    for key in map.keys() { if key != "managed_boundaries" && key != "native_observations" { return Err(format!("Unknown field {key}")); } }
    let managed = resolve_evidence(field(map, "managed_boundaries").ok_or("Missing managed_boundaries")?)?;
    let native_values = field(map, "native_observations").and_then(|v| v.array().ok()).ok_or("native_observations must be an array")?;
    if native_values.is_empty() { return Err("native_observations must name at least one record".into()); }
    let mut natives = Vec::new();
    for native in native_values { natives.push(resolve_evidence(native)?); }
    authenticate(&managed, "inspect_managed_native_boundaries", "managed_boundaries")?;
    let result = child(&managed, "normalized_result").ok_or("managed_boundaries is missing normalized_result")?;
    let managed_id = text_of(child(&managed, "evidence_id").unwrap_or(&Null)).unwrap_or("");
    let imports = child(result, "pinvoke_imports").and_then(|v| v.array().ok()).cloned().unwrap_or_default();
    let mut symbols = Vec::new();
    let mut modules = BTreeMap::new();
    let mut unsupported = 0u64;
    let mut accepted = 0u64;
    let mut links = vec![s(managed_id)];
    for native in &natives {
        let id = text_of(child(native, "evidence_id").unwrap_or(&Null)).unwrap_or("");
        if id == managed_id { return Err("Native observation Evidence must be distinct from managed boundary Evidence".into()); }
        links.push(s(id));
        let op = text_of(child(native, "operation").unwrap_or(&Null)).unwrap_or("");
        let (module_name, module_path) = observation_module(native);
        if !id.is_empty() && !module_name.is_empty() { modules.insert(id.to_string(), module_name.clone()); }
        if matches!(op, "inspect_macho" | "analyze_function" | "inspect_native_exports") {
            authenticate(native, op, "native_observations")?;
            accepted += 1;
            if op == "analyze_function" {
                let proc = child(child(native, "normalized_result").unwrap_or(&Null), "procedure").unwrap_or(&Null);
                if let Some(name) = text_of(child(proc, "name").unwrap_or(&Null)) {
                    let (item_name, item_path) = item_module(proc, &module_name, &module_path);
                    if !id.is_empty() && !item_name.is_empty() { modules.entry(id.to_string()).or_insert_with(|| item_name.clone()); }
                    symbols.push(NativeSymbol { evidence_id: id.to_string(), operation: op.to_string(), name: name.to_string(), address: text_of(child(proc, "address").unwrap_or(&Null)).unwrap_or("").to_string(), source: "function-dossier", module_name: item_name, module_path: item_path });
                }
            } else {
                for item in export_items(native) {
                    let name = if let Some(text) = text_of(item) { text } else { text_of(child(item, "name").unwrap_or(&Null)).unwrap_or("") };
                    if name.is_empty() { continue; }
                    let (item_name, item_path) = item_module(item, &module_name, &module_path);
                    if !id.is_empty() && !item_name.is_empty() { modules.entry(id.to_string()).or_insert_with(|| item_name.clone()); }
                    let source = if op == "inspect_native_exports" { "native-export" } else { "macho-export" };
                    symbols.push(NativeSymbol { evidence_id: id.to_string(), operation: op.to_string(), name: name.to_string(), address: text_of(child(item, "address").unwrap_or(&Null)).unwrap_or("").to_string(), source, module_name: item_name, module_path: item_path });
                }
            }
        } else { unsupported += 1; }
    }
    let mut rows = Vec::new();
    let mut verified = 0u64; let inferred = 0u64; let mut unresolved = 0u64; let mut contradicted = 0u64;
    for import in &imports {
        let name = text_of(child(import, "import_name").unwrap_or(&Null)).unwrap_or("");
        let scope = text_of(child(import, "import_scope_name").unwrap_or(&Null)).unwrap_or("");
        let exact: Vec<_> = symbols.iter().filter(|symbol| symbol.name == name).collect();
        let (status, basis, confidence, matched) = if exact.len() == 1 {
            let recorded = file_name_of_symbol(&exact[0].evidence_id, &modules);
            let module = if !exact[0].module_name.is_empty() { exact[0].module_name.clone() } else { recorded };
            if !scope.is_empty() && !module.is_empty() && !scope.eq_ignore_ascii_case(&module) { contradicted += 1; ("contradicted", "module-mismatch", "unknown", Some(exact[0])) }
            else if scope.is_empty() || module.is_empty() { unresolved += 1; ("unresolved", "module-identity-unknown", "unknown", Some(exact[0])) }
            else { verified += 1; ("verified", if exact[0].source == "function-dossier" { "exact-function-name" } else { "exact-export-name" }, "observed", Some(exact[0])) }
        } else { unresolved += 1; ("unresolved", if unsupported > 0 && symbols.is_empty() { "unsupported-native-evidence" } else { "no-native-candidate" }, "unknown", None) };
        let _ = inferred;
        let managed_decl = obj(vec![("call_convention", child(import, "call_convention").cloned().unwrap_or(s("unknown"))), ("char_set", child(import, "char_set").cloned().unwrap_or(s("unknown"))), ("declaration_verification", s("managed-declaration-only")), ("import_name", s(name)), ("import_scope_name", child(import, "import_scope_name").cloned().unwrap_or(Null)), ("member_name", child(import, "member_name").cloned().unwrap_or(Null)), ("member_token", child(import, "member_token").cloned().unwrap_or(Null)), ("no_mangle", child(import, "no_mangle").cloned().unwrap_or(Bool(false))), ("token", child(import, "token").cloned().unwrap_or(s("0x00000000")))]);
        let matched_json = matched.map(|symbol| symbol_json(symbol)).unwrap_or(Null);
        let candidates = if let Some(symbol) = matched { arr(vec![symbol_json(symbol)]) } else { arr(vec![]) };
        let mut item = obj(vec![("basis", s(basis)), ("candidates", candidates), ("confidence", s(confidence)), ("evidence_links", arr(vec![s(managed_id)])), ("limitations", arr(vec![s("A name match does not assign a native address from a managed token.")])), ("managed", managed_decl), ("matched_native", matched_json), ("status", s(status))]);
        let id = format!("mnv_pinvoke_{}", sha256_hex(item.string().as_bytes()));
        if let Obj(map) = &mut item { map.insert("item_id".into(), s(&id)); }
        rows.push(item);
    }
    let native_impls = child(result, "native_implementations").and_then(|v| v.array().ok()).map(|v| v.len()).unwrap_or(0);
    let runtime_provided = child(result, "native_implementations").and_then(|v| v.array().ok()).map(|v| v.iter().filter(|i| text_of(child(i, "boundary_kind").unwrap_or(&Null)) == Some("runtime-provided")).count()).unwrap_or(0);
    let mut body = obj(vec![
        ("algorithm", obj(vec![("name", s("rea-managed-native-verification")), ("token_identity", s("build-local")), ("token_to_address_mapping", s("not-inferred"))])),
        ("coverage", obj(vec![("status", s(if text_of(child(child(result, "coverage").unwrap_or(&Null), "state").unwrap_or(&Null)) == Some("complete") && unsupported == 0 { "complete-within-inputs" } else { "partial" }))])),
        ("evidence_links", arr(links)),
        ("limitations", arr(vec![s("Verification compares declaration names with native export or function names. It does not execute managed code or translate metadata tokens into native addresses.")])),
        ("managed_boundary", obj(vec![("artifact_path", child(child(result, "artifact").unwrap_or(&Null), "path").cloned().unwrap_or(s(""))), ("artifact_sha256", child(child(result, "artifact").unwrap_or(&Null), "sha256").cloned().unwrap_or(s(""))), ("coverage_state", child(child(result, "coverage").unwrap_or(&Null), "state").cloned().unwrap_or(s("unknown"))), ("evidence_id", s(managed_id)), ("metadata_status", child(child(result, "metadata").unwrap_or(&Null), "status").cloned().unwrap_or(s("unknown"))), ("mvid", module_mvid(child(result, "module"))), ("native_implementations_total", n(native_impls as u64)), ("pinvoke_imports_total", n(imports.len() as u64))])),
        ("native_implementations", obj(vec![("reason", s("Native method bodies stay unresolved because a managed token is not a native address.")), ("runtime_provided", n(runtime_provided as u64)), ("unresolved", n(native_impls as u64))])),
        ("native_observations", obj(vec![("accepted", n(accepted)), ("symbols", n(symbols.len() as u64)), ("total", n(natives.len() as u64)), ("unsupported", n(unsupported))])),
        ("pinvoke_imports", arr(rows)),
        ("summary", obj(vec![("contradicted", n(contradicted)), ("inferred", n(0u64)), ("native_body_unresolved", n(native_impls as u64)), ("unresolved", n(unresolved)), ("verified", n(verified))])),
    ]);
    let id = format!("mnv_{}", sha256_hex(body.string().as_bytes()));
    if let Obj(map) = &mut body { map.insert("verification_id".into(), s(&id)); }
    let sha = text_of(child(child(result, "artifact").unwrap_or(&Null), "sha256").unwrap_or(&Null)).unwrap_or("");
    Ok(evidence("verify_managed_native_boundaries", "", sha, None, parameters_of(args), body, vec!["Verification compares declaration names with native export or function names. It does not execute managed code or translate metadata tokens into native addresses.".into()], path_locations("")))
}
struct NativeSymbol { evidence_id: String, operation: String, name: String, address: String, source: &'static str, module_name: String, module_path: String }
fn export_items(evidence: &Json) -> Vec<&Json> {
    let result = child(evidence, "normalized_result").unwrap_or(&Null);
    let exports = child(result, "exports").unwrap_or(&Null);
    if let Some(items) = child(exports, "items").and_then(|value| value.array().ok()) { return items.iter().collect(); }
    if let Some(items) = exports.array().ok() { return items.iter().collect(); }
    if let Some(items) = child(result, "symbols").and_then(|value| value.array().ok()) { return items.iter().collect(); }
    Vec::new()
}
fn symbol_json(symbol: &NativeSymbol) -> Json {
    obj(vec![("address", if symbol.address.is_empty() { Null } else { s(&symbol.address) }), ("evidence_id", s(&symbol.evidence_id)), ("module_name", if symbol.module_name.is_empty() { Null } else { s(&symbol.module_name) }), ("module_path", if symbol.module_path.is_empty() { Null } else { s(&symbol.module_path) }), ("name", s(&symbol.name)), ("operation", s(&symbol.operation)), ("source", s(symbol.source))])
}
fn file_name_of_symbol(id: &str, modules: &BTreeMap<String, String>) -> String {
    modules.get(id).cloned().unwrap_or_default()
}
fn first_text<'a>(value: &'a Json, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| text_of(child(value, key).unwrap_or(&Null)).filter(|text| !text.is_empty()))
}
fn module_file_name(name: &str, path: &str) -> String {
    let candidate = if !path.is_empty() { file_name(path) } else { name.to_string() };
    if candidate.contains('\\') || candidate.contains('/') { file_name(&candidate) } else { candidate }
}
fn observation_module(evidence: &Json) -> (String, String) {
    let path = first_text(evidence, &["caller_input_path"]).unwrap_or_else(|| first_text(child(evidence, "subject").unwrap_or(&Null), &["local_path"]).unwrap_or("")).to_string();
    let nested_path = first_text(child(child(evidence, "normalized_result").unwrap_or(&Null), "artifact").unwrap_or(&Null), &["path"]).unwrap_or("").to_string();
    let path = if path.is_empty() { nested_path } else { path };
    let name = first_text(child(evidence, "subject").unwrap_or(&Null), &["name"])
        .or_else(|| first_text(child(evidence, "normalized_result").unwrap_or(&Null), &["module_name"]))
        .or_else(|| first_text(child(child(evidence, "normalized_result").unwrap_or(&Null), "module").unwrap_or(&Null), &["name"]))
        .unwrap_or("");
    (module_file_name(name, &path), path)
}
fn item_module(item: &Json, fallback_name: &str, fallback_path: &str) -> (String, String) {
    let path = first_text(item, &["module_path", "path"]).unwrap_or(fallback_path);
    let name = first_text(item, &["module_name", "module", "file"]).unwrap_or(fallback_name);
    (module_file_name(name, path), path.to_string())
}

fn import_reconstruction(args: &Json) -> std::result::Result<Json, String> {
    let map = as_obj(args)?;
    require_only(map, &["decompiler", "methods", "notes", "static_members"])?;
    let source = resolve_evidence(field(map, "static_members").ok_or("Missing static_members")?)?;
    authenticate(&source, "inspect_managed_members", "managed_members")?;
    let operation = text_of(child(&source, "operation").unwrap_or(&Null)).unwrap_or("");
    let predicate = text_of(child(&source, "predicate_type").unwrap_or(&Null)).unwrap_or("");
    if operation != "inspect_managed_members" || predicate != "rea.analysis" {
        return Err(format!("Expected rea.analysis inspect_managed_members Evidence, received {predicate} {operation}"));
    }
    let members = child(&source, "normalized_result").ok_or("static_members is missing normalized_result")?;
    let artifact = child(members, "artifact").ok_or("static members have no artifact")?;
    let artifact_sha = text_of(child(artifact, "sha256").unwrap_or(&Null)).filter(|value| is_sha256_text(value)).ok_or("static members artifact sha256 is not a digest")?;
    let artifact_path = text_of(child(artifact, "path").unwrap_or(&Null)).filter(|value| !value.is_empty()).ok_or("static members artifact path is empty")?;
    if let Some(identity) = child(&source, "subject").and_then(|subject| child(subject, "identity")) {
        if text_of(child(identity, "kind").unwrap_or(&Null)) == Some("file") {
            let subject_sha = text_of(child(identity, "sha256").unwrap_or(&Null)).unwrap_or("");
            if subject_sha != artifact_sha {
                let evidence_id = text_of(child(&source, "evidence_id").unwrap_or(&Null)).unwrap_or("");
                return Err(format!("Managed Evidence inspect_managed_members ({evidence_id}) subject SHA-256 {subject_sha} does not match normalized artifact SHA-256 {artifact_sha}"));
            }
        }
    }
    let module_row = reconstruction_module(members);
    let module_mvid_value = module_object_field(module_row, "mvid");
    if let Some(scope) = child(members, "identity_scope") {
        if !matches!(scope, Null) {
            let scoped = text_of(child(scope, "requires_artifact_sha256").unwrap_or(&Null)).unwrap_or("");
            if scoped != artifact_sha {
                let evidence_id = text_of(child(&source, "evidence_id").unwrap_or(&Null)).unwrap_or("");
                return Err(format!("Managed Evidence inspect_managed_members ({evidence_id}) token scope SHA-256 {scoped} does not match normalized artifact SHA-256 {artifact_sha}"));
            }
            if let Some(required) = child(scope, "requires_mvid").filter(|value| !matches!(value, Null)) {
                let required_text = text_of(required).unwrap_or("");
                let actual = text_of(&module_mvid_value).unwrap_or("");
                if required_text.to_ascii_lowercase() != actual.to_ascii_lowercase() {
                    let evidence_id = text_of(child(&source, "evidence_id").unwrap_or(&Null)).unwrap_or("");
                    return Err(format!("Managed Evidence inspect_managed_members ({evidence_id}) token scope MVID {required_text} does not match module MVID {actual}"));
                }
            }
        }
    }
    let decompiler = field(map, "decompiler").ok_or("Missing decompiler")?;
    let dmap = as_obj(decompiler)?;
    require_only(dmap, &["executable_sha256", "family", "name", "options", "version"])?;
    let name = required_text(field(dmap, "name"), "decompiler.name")?;
    let family = required_text(field(dmap, "family"), "decompiler.family")?;
    if !matches!(family, "ilspy" | "dnspy" | "dnlib" | "mono-cecil" | "other") {
        return Err("decompiler.family is not an admitted value".into());
    }
    let version = nullable_text(field(dmap, "version"), "decompiler.version")?;
    let executable_sha = nullable_digest(field(dmap, "executable_sha256"), "decompiler.executable_sha256")?;
    let options = match field(dmap, "options") {
        None => Vec::new(),
        Some(Arr(items)) => items.iter().map(|item| required_text(Some(item), "decompiler.options").map(str::to_owned)).collect::<std::result::Result<Vec<_>, _>>()?,
        Some(_) => return Err("decompiler.options must be an array of strings".into()),
    };
    let methods = match field(map, "methods") {
        Some(Arr(items)) if !items.is_empty() => items,
        Some(Arr(_)) => return Err("methods must name at least one reconstruction".into()),
        _ => return Err("methods must be an array".into()),
    };
    let notes = match field(map, "notes") {
        None => Vec::new(),
        Some(Arr(items)) => items.iter().map(|item| required_text(Some(item), "notes").map(str::to_owned)).collect::<std::result::Result<Vec<_>, _>>()?,
        Some(_) => return Err("notes must be an array of strings".into()),
    };
    let observed = child(members, "methods").and_then(|value| match value { Arr(items) => Some(items.as_slice()), _ => None }).ok_or("static members have no methods")?;
    let mut imported = Vec::new();
    let mut locks = Vec::new();
    for (index, method) in methods.iter().enumerate() {
        let mmap = as_obj(method).map_err(|_| format!("methods[{index}] must be an object"))?;
        require_only(mmap, &["normalized_il_sha256", "reconstruction", "signature_sha256", "token"])?;
        let tok = required_text(field(mmap, "token"), "method.token")?;
        if !is_metadata_token(tok) { return Err(format!("methods[{index}].token is not a metadata token")); }
        let sig = required_text(field(mmap, "signature_sha256"), "signature_sha256")?;
        if !is_sha256_text(sig) { return Err("signature_sha256 must be a lowercase SHA-256 digest".into()); }
        let il_value = field(mmap, "normalized_il_sha256").ok_or("normalized_il_sha256 is required")?;
        let il = match il_value {
            Null => None,
            Str(value) if is_sha256_text(value) => Some(value.as_str()),
            _ => return Err("normalized_il_sha256 must be a lowercase SHA-256 digest or null".into()),
        };
        let found = observed.iter().find(|item| {
            text_of(child(item, "token").unwrap_or(&Null)) == Some(tok)
                && text_of(child(child(item, "signature").unwrap_or(&Null), "raw_sha256").unwrap_or(&Null)) == Some(sig)
                && text_of(child(child(item, "body").unwrap_or(&Null), "status").unwrap_or(&Null)) == Some("present")
                && il.is_some()
                && text_of(child(child(item, "body").unwrap_or(&Null), "normalized_il_sha256").unwrap_or(&Null)) == il
        });
        let Some(found) = found else {
            return Err(format!("Reconstruction method lock {tok} does not match a static managed member observation"));
        };
        let recon = as_obj(field(mmap, "reconstruction").ok_or("reconstruction")?)?;
        require_only(recon, &["end_line", "kind", "language", "source_path", "start_line", "text", "text_sha256"])?;
        let kind = required_text(field(recon, "kind"), "reconstruction.kind")?;
        if !matches!(kind, "decompiled-csharp" | "decompiled-il" | "semantic-pseudocode") {
            return Err("reconstruction.kind is not an admitted value".into());
        }
        let language = required_text(field(recon, "language"), "reconstruction.language")?;
        if !matches!(language, "csharp" | "il" | "pseudocode") {
            return Err("reconstruction.language is not an admitted value".into());
        }
        let text = required_text(field(recon, "text"), "reconstruction.text")?;
        let digest = sha256_hex(text.as_bytes());
        if let Some(given) = field(recon, "text_sha256") {
            let given = text_of(given).ok_or("reconstruction.text_sha256 must be a digest")?;
            if given != digest { return Err(format!("Reconstruction text hash mismatch for {tok}")); }
        }
        locks.push(obj(vec![
            ("normalized_il_sha256", il_value.clone()),
            ("signature_sha256", s(sig)),
            ("token", s(tok)),
        ]));
        imported.push(obj(vec![
            ("body_sha256", child(child(found, "body").unwrap_or(&Null), "il_sha256").cloned().unwrap_or(Null)),
            ("declaring_type", child(found, "declaring_type").cloned().unwrap_or(Null)),
            ("il_size", child(child(found, "body").unwrap_or(&Null), "il_size").cloned().unwrap_or(n(0u64))),
            ("name", child(found, "name").cloned().unwrap_or(s(""))),
            ("normalized_il_sha256", child(child(found, "body").unwrap_or(&Null), "normalized_il_sha256").cloned().unwrap_or(Null)),
            ("reconstruction", obj(vec![
                ("end_line", nullable_line(field(recon, "end_line"), "reconstruction.end_line")?),
                ("kind", s(kind)),
                ("language", s(language)),
                ("line_count", n(js_line_count(text))),
                ("source_path", nullable_text(field(recon, "source_path"), "reconstruction.source_path")?),
                ("start_line", nullable_line(field(recon, "start_line"), "reconstruction.start_line")?),
                ("text", s(text)),
                ("text_length", n(text.encode_utf16().count() as u64)),
                ("text_sha256", s(&digest)),
            ])),
            ("signature_sha256", s(sig)),
            ("token", s(tok)),
            ("validation", obj(vec![
                ("canonical_observation", b(false)),
                ("confidence_floor", s("inference")),
                ("exact_build_required", b(true)),
                ("matched_static_member", b(true)),
            ])),
        ]));
    }
    let option_values = options.iter().map(|item| s(item)).collect::<Vec<_>>();
    let options_sha = sha256_hex(arr(option_values.clone()).string().as_bytes());
    let limitations = [
        "Decompiler output is imported as reconstruction evidence and analyst inference; metadata and IL observations remain canonical.",
        "This operation did not execute, load, reflect over, debug, instrument, patch, or decompile the target artifact.",
        "The imported reconstruction is valid only for the exact artifact SHA-256, MVID, method signature, and normalized IL shape recorded here.",
        "Obfuscated names, decompiler variables, and control-flow restructuring are not treated as proof without separate validation.",
    ];
    let csharp = imported.iter().filter(|method| text_of(child(child(method, "reconstruction").unwrap_or(&Null), "kind").unwrap_or(&Null)) == Some("decompiled-csharp")).count();
    let il_count = imported.iter().filter(|method| text_of(child(child(method, "reconstruction").unwrap_or(&Null), "kind").unwrap_or(&Null)) == Some("decompiled-il")).count();
    let pseudo = imported.iter().filter(|method| text_of(child(child(method, "reconstruction").unwrap_or(&Null), "kind").unwrap_or(&Null)) == Some("semantic-pseudocode")).count();
    let text_bytes: usize = imported.iter().map(|method| text_of(child(child(method, "reconstruction").unwrap_or(&Null), "text").unwrap_or(&Null)).unwrap_or("").len()).sum();
    let evidence_id = text_of(child(&source, "evidence_id").unwrap_or(&Null)).unwrap_or("");
    let decompiler_record = obj(vec![
        ("executable_sha256", executable_sha),
        ("family", s(family)),
        ("name", s(name)),
        ("options", arr(option_values)),
        ("options_sha256", s(&options_sha)),
        ("version", version),
    ]);
    let mut body = obj(vec![
        ("decompiler", decompiler_record.clone()),
        ("evidence_links", arr(vec![s(evidence_id)])),
        ("executed", b(false)),
        ("limitations", arr(limitations.iter().map(|text| s(text)).collect())),
        ("methods", arr(imported)),
        ("notes", arr(notes.iter().map(|text| s(text)).collect())),
        ("phase", s("reconstruction-import")),
        ("static_observation", obj(vec![
            ("artifact_path", s(artifact_path)),
            ("artifact_sha256", s(artifact_sha)),
            ("byte_length", child(artifact, "byte_length").cloned().unwrap_or(n(0u64))),
            ("evidence_id", s(evidence_id)),
            ("metadata_status", child(child(members, "metadata").unwrap_or(&Null), "status").cloned().unwrap_or(s("unknown"))),
            ("module_name", module_object_field(module_row, "name")),
            ("mvid", module_mvid_value),
        ])),
        ("summary", obj(vec![
            ("decompiled_csharp_methods", n(csharp as u64)),
            ("decompiled_il_methods", n(il_count as u64)),
            ("imported_methods", n(methods.len() as u64)),
            ("pseudocode_methods", n(pseudo as u64)),
            ("total_text_bytes", n(text_bytes as u64)),
        ])),
    ]);
    let reconstruction_id = format!("mre_{}", sha256_hex(body.string().as_bytes()));
    if let Obj(fields) = &mut body { fields.insert("reconstruction_id".into(), s(&reconstruction_id)); }
    let parameters = obj(vec![
        ("decompiler", decompiler_record),
        ("method_locks", arr(locks)),
        ("notes", arr(notes.iter().map(|text| s(text)).collect())),
        ("static_members_evidence_id", s(evidence_id)),
    ]);
    let limitations_json = arr(limitations.iter().map(|text| s(text)).collect());
    let links = arr(vec![s(evidence_id)]);
    let locations = arr(vec![obj(vec![("kind", s("artifact-path")), ("path", s(artifact_path))])]);
    let identity = obj(vec![
        ("architecture", Null),
        ("format", s("pe")),
        ("kind", s("file")),
        ("selection", Null),
        ("sha256", s(artifact_sha)),
    ]);
    let provider = obj(vec![
        ("id", s("rea-dotnet-workflows")),
        ("name", s("REA managed-code workflows")),
        ("version", s("1")),
    ]);
    // The identifier is the canonical digest of the record's own semantic
    // fields. Sealing it here keeps this producer and every verifier of the
    // record on one derivation.
    Ok(crate::evidence_bundle::seal_evidence_record(obj(vec![
        ("analysis_profile", Null),
        ("authority", s("analyst-inference")),
        ("confidence", s("inferred")),
        ("environment", Null),
        ("evidence_format", n(2u64)),
        ("evidence_links", links),
        ("limitations", limitations_json),
        ("locations", locations),
        ("normalized_result", body),
        ("operation", s("import_managed_reconstruction")),
        ("parameters", parameters),
        ("predicate_type", s("rea.managed-reconstruction-import")),
        ("provider", provider),
        ("raw_result", Null),
        ("relationship_coverage", Null),
        ("subject", obj(vec![
            ("identity", identity),
            ("local_path", s(artifact_path)),
            ("name", s(&file_name(artifact_path))),
        ])),
    ])))
}

fn require_only(map: &BTreeMap<String, Json>, allowed: &[&str]) -> std::result::Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) { return Err(format!("Unknown field {key}")); }
    }
    Ok(())
}

fn required_text<'a>(value: Option<&'a Json>, label: &str) -> std::result::Result<&'a str, String> {
    match value.and_then(text_of) {
        Some(text) if !text.is_empty() => Ok(text),
        _ => Err(format!("{label} must be non-empty text")),
    }
}

fn nullable_text(value: Option<&Json>, label: &str) -> std::result::Result<Json, String> {
    match value {
        None | Some(Null) => Ok(Null),
        Some(Str(text)) if !text.is_empty() => Ok(s(text)),
        _ => Err(format!("{label} must be non-empty text or null")),
    }
}

fn nullable_digest(value: Option<&Json>, label: &str) -> std::result::Result<Json, String> {
    match value {
        None | Some(Null) => Ok(Null),
        Some(Str(text)) if is_sha256_text(text) => Ok(s(text)),
        _ => Err(format!("{label} must be a lowercase SHA-256 digest or null")),
    }
}

fn nullable_line(value: Option<&Json>, label: &str) -> std::result::Result<Json, String> {
    match value {
        None | Some(Null) => Ok(Null),
        Some(Num(raw)) if raw.bytes().all(|byte| byte.is_ascii_digit()) && raw != "0" && !raw.starts_with('0') => Ok(Num(raw.clone())),
        Some(Num(raw)) if raw == "0" => Err(format!("{label} must be an integer greater than or equal to 1")),
        _ => Err(format!("{label} must be an integer greater than or equal to 1 or null")),
    }
}

fn is_sha256_text(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn is_metadata_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10 && bytes[0] == b'0' && bytes[1] == b'x' && bytes[2..].iter().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn js_line_count(text: &str) -> u64 {
    if text.is_empty() { return 0; }
    let bytes = text.as_bytes();
    let mut count = 1u64;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' {
            count += 1;
            if index + 1 < bytes.len() && bytes[index + 1] == b'\n' { index += 1; }
        } else if bytes[index] == b'\n' {
            count += 1;
        }
        index += 1;
    }
    count
}

fn reconstruction_module(members: &Json) -> Option<&Json> {
    match child(members, "module") {
        Some(value) if !matches!(value, Null) => Some(value),
        _ => child(members, "metadata").and_then(|metadata| child(metadata, "unresolved_module_name")).filter(|value| !matches!(value, Null)),
    }
}

fn module_object_field(module: Option<&Json>, key: &str) -> Json {
    match module {
        Some(Obj(_)) => child(module.unwrap(), key).filter(|value| !matches!(value, Null)).cloned().unwrap_or(Null),
        _ => Null,
    }
}

fn authenticate_semantic_evidence(record: &Json) -> std::result::Result<(), String> {
    if child(record, "kind").and_then(text_of) == Some("retained-evidence") {
        return Err("Retained Evidence references require the originating MCP session.".into());
    }
    let evidence_id = text_of(child(record, "evidence_id").unwrap_or(&Null)).ok_or("Evidence validation failed at evidence_id")?;
    let names = [
        "subject", "provider", "analysis_profile", "predicate_type", "operation", "parameters", "raw_result",
        "normalized_result", "confidence", "authority", "environment", "limitations", "relationship_coverage",
        "locations", "evidence_links",
    ];
    for name in names {
        if child(record, name).is_none() { return Err(format!("Evidence validation failed at {name}")); }
    }
    if child(record, "subject").and_then(|subject| child(subject, "identity")).is_none() {
        return Err("Evidence validation failed at subject.identity".into());
    }
    // The identifier is the canonical digest of the record's own semantic
    // fields, so this verification and the producer of the record derive it
    // the same way.
    let observed = crate::evidence_bundle::evidence_id(record);
    if observed != evidence_id { return Err("Evidence semantic identifier does not match its record".into()); }
    Ok(())
}

fn project_graph(args: &Json) -> std::result::Result<Json, String> {
    let map = as_obj(args)?;
    for key in map.keys() { if !matches!(key.as_str(), "managed_artifact" | "managed_members" | "managed_native_boundaries") { return Err(format!("Unknown field {key}")); } }
    let sources = ["managed_artifact", "managed_members", "managed_native_boundaries"];
    let mut present = Vec::new();
    for name in sources {
        if let Some(value) = field(map, name) {
            let resolved = resolve_evidence(value)?;
            let operation = match name { "managed_artifact" => "inspect_managed_artifact", "managed_members" => "inspect_managed_members", _ => "inspect_managed_native_boundaries" };
            authenticate(&resolved, operation, name)?;
            present.push((name, resolved));
        }
    }
    if present.is_empty() { return Err("Provide at least one managed Evidence source".into()); }
    let mut ids = Vec::new();
    for (_, value) in &present { let id = text_of(child(value, "evidence_id").unwrap_or(&Null)).unwrap_or(""); if ids.iter().any(|seen| seen == id) { return Err("Managed application graph Evidence IDs must be unique".into()); } ids.push(id.to_string()); }
    let artifact = present.iter().find(|(name, _)| *name == "managed_artifact").map(|(_, value)| value);
    let members = present.iter().find(|(name, _)| *name == "managed_members").map(|(_, value)| value);
    let boundaries = present.iter().find(|(name, _)| *name == "managed_native_boundaries").map(|(_, value)| value);
    let mut seen_sha: Option<String> = None;
    for value in [artifact, members, boundaries].into_iter().flatten() {
        let record_sha = text_of(child(child(child(value, "normalized_result").unwrap_or(&Null), "artifact").unwrap_or(&Null), "sha256").unwrap_or(&Null)).unwrap_or("");
        if record_sha.len() != 64 || !record_sha.chars().all(|c| c.is_ascii_hexdigit()) { return Err("A supplied record does not name an artifact SHA-256".into()); }
        if let Some(previous) = &seen_sha { if previous != record_sha { return Err("Managed Evidence records do not share an artifact SHA-256".into()); } }
        else { seen_sha = Some(record_sha.to_string()); }
    }
    let sha = seen_sha.unwrap_or_default();
    let path = [artifact, members, boundaries].into_iter().flatten().find_map(|v| text_of(child(child(child(v, "normalized_result").unwrap_or(&Null), "artifact").unwrap_or(&Null), "path").unwrap_or(&Null))).unwrap_or("artifact.pe").to_string();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let links: Vec<String> = present.iter().map(|(_, v)| text_of(child(v, "evidence_id").unwrap_or(&Null)).unwrap_or("").to_string()).collect();
    let root = graph_node("artifact", obj(vec![("sha256", s(&sha)), ("stability", s("global-exact")), ("strategy", s("content-digest"))]), &path, &sha, &links, "project-managed-artifact", "complete");
    let root_id = text_of(child(&root, "node_id").unwrap_or(&Null)).unwrap_or("").to_string();
    nodes.push(root);
    if let Some(artifact) = artifact.and_then(|v| child(v, "normalized_result")) {
        if let Some(asm) = child(artifact, "assembly").filter(|v| !matches!(v, Null)) {
            let node = graph_node("managed-assembly", local_identity(&sha, "managed-assembly", text_of(child(asm, "token").unwrap_or(&Null)).unwrap_or("")), text_of(child(asm, "name").unwrap_or(&Null)).unwrap_or(""), &sha, &links, "inspect_managed_artifact", coverage_state(artifact));
            let id = text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string();
            edges.push(graph_edge(&root_id, &id, "contains", obj(vec![("kind", s("declares-managed-assembly"))]), &sha, &links));
            nodes.push(node);
        }
    }
    let module_source = members.or(boundaries).or(artifact);
    if let Some(source) = module_source.and_then(|v| child(v, "normalized_result")).and_then(|r| child(r, "module")).filter(|v| !matches!(v, Null)) {
        let key = text_of(child(source, "mvid").unwrap_or(&Null)).unwrap_or_else(|| text_of(child(source, "token").unwrap_or(&Null)).unwrap_or(""));
        let node = graph_node("managed-module", local_identity(&sha, "managed-module", key), text_of(child(source, "name").unwrap_or(&Null)).unwrap_or(""), &sha, &links, "project-managed-module", "complete");
        let id = text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string();
        edges.push(graph_edge(&root_id, &id, "contains", obj(vec![("kind", s("declares-managed-module"))]), &sha, &links));
        nodes.push(node);
    }
    let mut type_ids = BTreeMap::new();
    let mut method_ids = BTreeMap::new();
    let mut field_ids = BTreeMap::new();
    let mut omitted: BTreeMap<String, u64> = BTreeMap::new();
    let note = |omitted: &mut BTreeMap<String, u64>, reason: &str| { *omitted.entry(reason.to_string()).or_insert(0) += 1; };
    if let Some(result) = members.and_then(|v| child(v, "normalized_result")) {
        let state = coverage_state(result);
        for ty in child(result, "types").and_then(|v| v.array().ok()).into_iter().flatten() {
            let node = graph_node("managed-type", local_identity(&sha, "managed-type-token", text_of(child(ty, "token").unwrap_or(&Null)).unwrap_or("")), text_of(child(ty, "full_name").unwrap_or(&Null)).unwrap_or(""), &sha, &links, "inspect_managed_members", state);
            type_ids.insert(text_of(child(ty, "token").unwrap_or(&Null)).unwrap_or("").to_string(), text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string());
            nodes.push(node);
        }
        for method in child(result, "methods").and_then(|v| v.array().ok()).into_iter().flatten() {
            let node = graph_node("managed-method", local_identity(&sha, "managed-method-token", text_of(child(method, "token").unwrap_or(&Null)).unwrap_or("")), text_of(child(method, "name").unwrap_or(&Null)).unwrap_or(""), &sha, &links, "inspect_managed_members", state);
            method_ids.insert(text_of(child(method, "token").unwrap_or(&Null)).unwrap_or("").to_string(), text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string());
            nodes.push(node);
        }
        for field in child(result, "fields").and_then(|v| v.array().ok()).into_iter().flatten() {
            let node = graph_node("managed-field", local_identity(&sha, "managed-field-token", text_of(child(field, "token").unwrap_or(&Null)).unwrap_or("")), text_of(child(field, "name").unwrap_or(&Null)).unwrap_or(""), &sha, &links, "inspect_managed_members", state);
            field_ids.insert(text_of(child(field, "token").unwrap_or(&Null)).unwrap_or("").to_string(), text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string());
            nodes.push(node);
        }
        let mut omitted_calls = BTreeMap::new();
        for call in child(result, "call_edges").and_then(|v| v.array().ok()).into_iter().flatten() {
            let opcode = text_of(child(call, "opcode").unwrap_or(&Null)).unwrap_or("");
            let target = text_of(child(call, "target_token").unwrap_or(&Null)).unwrap_or("");
            let caller = text_of(child(call, "caller_token").unwrap_or(&Null)).unwrap_or("");
            if matches!(opcode, "ldftn" | "ldvirtftn") { note(&mut omitted_calls, "method-reference"); continue; }
            if !matches!(opcode, "call" | "callvirt" | "newobj" | "jmp") { note(&mut omitted_calls, "unprojected-call"); continue; }
            if target.to_ascii_lowercase().starts_with("0x0a") { note(&mut omitted_calls, "member-reference"); continue; }
            if target.to_ascii_lowercase().starts_with("0x2b") { note(&mut omitted_calls, "generic method-instantiation"); continue; }
            let Some(source) = method_ids.get(caller) else { note(&mut omitted_calls, "missing-node"); continue; };
            let Some(dest) = method_ids.get(target) else { note(&mut omitted_calls, "missing-node"); continue; };
            if source == dest { note(&mut omitted_calls, "recursive self-call"); continue; }
            edges.push(graph_edge(source, dest, "calls", obj(vec![("kind", s("managed-call")), ("opcodes", obj(vec![(opcode, n(1u64))])), ("site_count", n(1u64))]), &sha, &links));
        }
        for access in child(result, "field_accesses").and_then(|v| v.array().ok()).into_iter().flatten() {
            let opcode = text_of(child(access, "opcode").unwrap_or(&Null)).unwrap_or("");
            let target = text_of(child(access, "field_token").unwrap_or(&Null)).unwrap_or("");
            let method = text_of(child(access, "method_token").unwrap_or(&Null)).unwrap_or("");
            if target.to_ascii_lowercase().starts_with("0x0a") { note(&mut omitted_calls, "member-reference field"); continue; }
            let Some(source) = method_ids.get(method) else { note(&mut omitted_calls, "missing field-access method"); continue; };
            let Some(dest) = field_ids.get(target) else { note(&mut omitted_calls, "missing field-access field"); continue; };
            edges.push(graph_edge(source, dest, "accesses", obj(vec![("kind", s("managed-field-access")), ("opcode", s(opcode)), ("site_count", n(1u64))]), &sha, &links));
        }
        for (reason, count) in omitted_calls { *omitted.entry(reason).or_insert(0) += count; }
    }
    if let Some(result) = boundaries.and_then(|v| child(v, "normalized_result")) {
        for import in child(result, "pinvoke_imports").and_then(|v| v.array().ok()).into_iter().flatten() {
            let node = graph_node("managed-pinvoke-import", local_identity(&sha, "managed-pinvoke-token", text_of(child(import, "token").unwrap_or(&Null)).unwrap_or("")), text_of(child(import, "import_name").unwrap_or(&Null)).unwrap_or(""), &sha, &links, "inspect_managed_native_boundaries", coverage_state(result));
            let id = text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string();
            let owner = text_of(child(import, "member_token").unwrap_or(&Null)).and_then(|t| method_ids.get(t)).unwrap_or(&root_id);
            edges.push(graph_edge(owner, &id, "imports", obj(vec![("import_name", child(import, "import_name").cloned().unwrap_or(s(""))), ("import_scope_name", child(import, "import_scope_name").cloned().unwrap_or(Null)), ("kind", s("managed-pinvoke"))]), &sha, &links));
            nodes.push(node);
        }
        for implementation in child(result, "native_implementations").and_then(|v| v.array().ok()).into_iter().flatten() {
            let token_text = text_of(child(implementation, "token").unwrap_or(&Null)).unwrap_or("");
            let name = text_of(child(implementation, "name").unwrap_or(&Null)).unwrap_or("");
            let key = if token_text.is_empty() { name } else { token_text };
            let node = graph_node("managed-native-implementation", local_identity(&sha, "managed-native-implementation", key), name, &sha, &links, "inspect_managed_native_boundaries", coverage_state(result));
            let id = text_of(child(&node, "node_id").unwrap_or(&Null)).unwrap_or("").to_string();
            let owner = method_ids.get(token_text).unwrap_or(&root_id);
            edges.push(graph_edge(owner, &id, "contains", obj(vec![("boundary_kind", child(implementation, "boundary_kind").cloned().unwrap_or(s("mixed-or-unknown"))), ("kind", s("managed-native-implementation"))]), &sha, &links));
            nodes.push(node);
        }
    }
    let mut limitations = vec!["Managed graph projection preserves static metadata observations only; it does not execute managed code, load assemblies, or map managed tokens to native addresses.".to_string()];
    if members.is_none() { limitations.push("Managed member Evidence was not supplied; type, method, and field nodes are absent.".into()); }
    if artifact.is_none() { limitations.push("Managed artifact Evidence was not supplied; assembly identity observations are absent.".into()); }
    if boundaries.is_none() { limitations.push("Managed native-boundary Evidence was not supplied; P/Invoke and native-implementation nodes are absent.".into()); }
    let omitted_count: u64 = omitted.values().sum();
    if omitted_count > 0 {
        let mut reasons: Vec<String> = omitted.iter().map(|(reason, count)| format!("{count} {reason} sites were not projected")).collect();
        reasons.sort();
        limitations.extend(reasons);
    }
    let graph_limits = { let mut v = limitations.clone(); v.sort(); v.dedup(); v };
    let omitted_limits: Vec<Json> = omitted.iter().map(|(reason, count)| s(&format!("{reason}:{count}"))).collect();
    let graph_status = if omitted_count == 0 { "complete" } else { "partial" };
    let graph_body = obj(vec![
        ("coverage", obj(vec![("limits", arr(omitted_limits)), ("omitted_count", n(omitted_count)), ("status", s(graph_status)), ("truncated", b(false))])),
        ("edges", arr(edges.clone())), ("limitations", arr(graph_limits.iter().map(|t| s(t)).collect())), ("nodes", arr(nodes.clone())), ("root_node_ids", arr(vec![s(&root_id)])), ("schema", s("ApplicationGraph")),
    ]);
    let graph_id = format!("jag_{}", sha256_hex(graph_body.string().as_bytes()));
    let graph = if let Obj(mut map) = graph_body { map.insert("graph_id".into(), s(&graph_id)); Obj(map) } else { graph_body };
    let summary = obj(vec![("assemblies", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-assembly")).count() as u64)), ("calls", n(edges.iter().filter(|e| text_of(child(e, "relation").unwrap_or(&Null)) == Some("calls")).count() as u64)), ("field_accesses", n(edges.iter().filter(|e| text_of(child(e, "relation").unwrap_or(&Null)) == Some("accesses")).count() as u64)), ("fields", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-field")).count() as u64)), ("graph_edges", n(edges.len() as u64)), ("graph_nodes", n(nodes.len() as u64)), ("methods", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-method")).count() as u64)), ("modules", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-module")).count() as u64)), ("native_implementations", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-native-implementation")).count() as u64)), ("pinvoke_imports", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-pinvoke-import")).count() as u64)), ("types", n(nodes.iter().filter(|n| text_of(child(n, "kind").unwrap_or(&Null)) == Some("managed-type")).count() as u64))]);
    let mut body = obj(vec![
        ("coverage", obj(vec![("status", s(if omitted_count == 0 { "complete-within-inputs" } else { "partial" }))])),
        ("evidence_links", arr(links.iter().map(|id| s(id)).collect())),
        ("graph", graph), ("limitations", arr(limitations.iter().map(|t| s(t)).collect())), ("root_artifact_sha256", s(&sha)),
        ("source_evidence", obj(vec![("managed_artifact_evidence_id", artifact.and_then(|v| child(v, "evidence_id")).cloned().unwrap_or(Null)), ("managed_members_evidence_id", members.and_then(|v| child(v, "evidence_id")).cloned().unwrap_or(Null)), ("managed_native_boundaries_evidence_id", boundaries.and_then(|v| child(v, "evidence_id")).cloned().unwrap_or(Null))])),
        ("summary", summary),
    ]);
    let id = format!("magp_{}", sha256_hex(body.string().as_bytes()));
    if let Obj(map) = &mut body { map.insert("projection_id".into(), s(&id)); }
    Ok(evidence("project_managed_application_graph", &path, &sha, None, parameters_of(args), body, limitations, path_locations(&path)))
}
fn coverage_state(result: &Json) -> &'static str { if text_of(child(child(result, "coverage").unwrap_or(&Null), "state").unwrap_or(&Null)) == Some("complete") { "complete" } else { "partial" } }
fn local_identity(sha: &str, namespace: &str, key: &str) -> Json { obj(vec![("artifact_sha256", s(sha)), ("key", s(key)), ("namespace", s(namespace)), ("stability", s("artifact-version")), ("strategy", s("artifact-local-key"))]) }
fn graph_node(kind: &str, identity: Json, label: &str, sha: &str, links: &[String], operation: &str, state: &str) -> Json {
    let semantic = obj(vec![("identity", identity.clone()), ("kind", s(kind))]);
    let node_id = format!("jag_node_{}", sha256_hex(semantic.string().as_bytes()));
    let evidence = graph_evidence(sha, links, operation, state);
    let label_json = if label.is_empty() { Null } else { s(label) };
    let properties = obj(vec![("format", s("pe")), ("source", s("managed-application-graph"))]);
    let observation = obj(vec![("evidence", evidence), ("label", label_json), ("node_id", s(&node_id)), ("properties", properties), ("source_map_reference", Null)]);
    let observation_id = format!("jag_observation_{}", sha256_hex(observation.string().as_bytes()));
    let stored = obj(vec![("evidence", child(&observation, "evidence").cloned().unwrap_or(Null)), ("identifier_strategy", obj(vec![("stability", s("observation-exact")), ("strategy", s("semantic-content-sha256"))])), ("label", child(&observation, "label").cloned().unwrap_or(Null)), ("observation_id", s(&observation_id)), ("properties", child(&observation, "properties").cloned().unwrap_or(obj(vec![]))), ("source_map_reference", Null)]);
    obj(vec![("identity", identity), ("kind", s(kind)), ("node_id", s(&node_id)), ("observations", arr(vec![stored]))])
}
fn graph_edge(source: &str, target: &str, relation: &str, properties: Json, sha: &str, links: &[String]) -> Json {
    let evidence = graph_evidence(sha, links, "project-managed-contains", "complete");
    let semantic = obj(vec![("evidence", evidence.clone()), ("properties", properties.clone()), ("relation", s(relation)), ("source_node_id", s(source)), ("target_node_id", s(target))]);
    let edge_id = format!("jag_edge_{}", sha256_hex(semantic.string().as_bytes()));
    obj(vec![("edge_id", s(&edge_id)), ("evidence", evidence), ("identifier_strategy", obj(vec![("stability", s("relationship-exact")), ("strategy", s("semantic-content-sha256"))])), ("properties", properties), ("relation", s(relation)), ("source_node_id", s(source)), ("target_node_id", s(target))])
}
fn graph_evidence(sha: &str, links: &[String], operation: &str, state: &str) -> Json {
    let mut ids: Vec<String> = links.iter().filter(|id| !id.is_empty()).cloned().collect();
    ids.sort();
    ids.dedup();
    let name = std::path::Path::new("managed").join(file_name("artifact"));
    let _ = name;
    let safe = file_name(sha);
    let coverage = if state == "complete" { obj(vec![("limits", arr(vec![])), ("omitted_count", n(0u64)), ("status", s("complete")), ("truncated", b(false))]) } else { obj(vec![("limits", arr(vec![])), ("omitted_count", Null), ("status", s(state)), ("truncated", b(false))]) };
    obj(vec![
        ("artifact", obj(vec![("artifact_id", s(&format!("art_{sha}"))), ("available", b(true)), ("sha256", s(sha))])),
        ("authority", s("managed-static-analysis")), ("confidence", s("exact")), ("coverage", coverage),
        ("evidence_ids", arr(ids.iter().map(|id| s(id)).collect())),
        ("extractor", obj(vec![("executable_sha256", Null), ("name", s("rea-dotnet-static")), ("operation", s(operation)), ("version", s("1"))])),
        ("limitations", if state == "complete" { arr(vec![]) } else { arr(vec![s("The source managed Evidence slice is incomplete; unreturned or unavailable items remain unobserved.")]) }),
        ("location", obj(vec![("available", b(true)), ("value", obj(vec![("kind", s("artifact-path")), ("path", s(&format!("managed/{safe}")))]))])),
        ("state", s("observed")),
    ])
}
