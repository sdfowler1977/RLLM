//! Behavioural fixture for the multi-ISA binary analysis subsystem.
//!
//! The fixture compiles the binary analysis modules of the core against a small
//! JSON shim that mirrors the crate-root contract of core/lib.rs and a shim of
//! the shared REA helpers, then decodes real machine code for every supported
//! instruction set, emits typed pseudocode, discovers functions, demangles
//! symbols and diffs two images.
//! The output directory is taken from argv[1] and defaults to a directory
//! under the system temporary directory, never the working directory.
#![allow(dead_code)]

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Json {
    #[default]
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(JsonObject),
}
use Json::*;

pub type Result<T> = std::result::Result<T, String>;
pub type JsonField = (String, Json);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonObject(Vec<JsonField>);

impl JsonObject {
    pub fn new() -> Self {
        Self(Vec::new())
    }
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }
    pub fn insert(&mut self, key: String, value: Json) -> Option<Json> {
        match self.0.iter_mut().find(|(name, _)| *name == key) {
            Some(slot) => Some(std::mem::replace(&mut slot.1, value)),
            None => {
                self.0.push((key, value));
                None
            }
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<Json> {
        let index = self.0.iter().position(|(name, _)| name == key)?;
        Some(self.0.remove(index).1)
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&String, &Json)> + ExactSizeIterator {
        self.0.iter().map(|(key, value)| (key, value))
    }
}

impl FromIterator<JsonField> for JsonObject {
    fn from_iter<I: IntoIterator<Item = JsonField>>(fields: I) -> Self {
        let mut out: Vec<JsonField> = fields.into_iter().collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.dedup_by(|later, earlier| {
            if later.0 != earlier.0 {
                return false;
            }
            std::mem::swap(&mut later.1, &mut earlier.1);
            true
        });
        Self(out)
    }
}

pub fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(key, value)| (key.into(), value)).collect())
}

pub fn s(value: &str) -> Json {
    Str(value.into())
}

impl Json {
    pub fn get(&self, key: &str) -> Result<&Json> {
        match self {
            Obj(fields) => fields.get(key).ok_or_else(|| format!("Missing {key}")),
            _ => Err("Expected object".into()),
        }
    }
    pub fn text(&self) -> Result<&str> {
        match self {
            Str(value) => Ok(value),
            _ => Err("Expected text".into()),
        }
    }
    pub fn string(&self) -> String {
        match self {
            Null => "null".to_string(),
            Bool(value) => value.to_string(),
            Num(token) => token.clone(),
            Str(text) => format!("\"{text}\""),
            Arr(items) => format!("[{}]", items.iter().map(|item| item.string()).collect::<Vec<_>>().join(",")),
            Obj(fields) => format!("{{{}}}", fields.iter().map(|(key, value)| format!("\"{key}\":{}", value.string())).collect::<Vec<_>>().join(",")),
        }
    }
}

/// A small JSON reader for the shim; the application parser is not compiled here.
pub fn parse(text: &str) -> Result<Json> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    fn skip(bytes: &[u8], index: &mut usize) {
        while *index < bytes.len() && matches!(bytes[*index], b' ' | b'\n' | b'\r' | b'\t') {
            *index += 1;
        }
    }
    fn value(bytes: &[u8], index: &mut usize) -> Result<Json> {
        skip(bytes, index);
        match bytes.get(*index) {
            Some(b'"') => {
                *index += 1;
                let mut out = String::new();
                loop {
                    let byte = *bytes.get(*index).ok_or("Unterminated text")?;
                    *index += 1;
                    match byte {
                        b'"' => return Ok(Str(out)),
                        b'\\' => {
                            let escape = *bytes.get(*index).ok_or("Missing escape")?;
                            *index += 1;
                            match escape {
                                b'"' | b'\\' | b'/' => out.push(escape as char),
                                b'n' => out.push('\n'),
                                b't' => out.push('\t'),
                                b'r' => out.push('\r'),
                                b'b' => out.push('\u{8}'),
                                b'f' => out.push('\u{c}'),
                                _ => return Err("Invalid escape".into()),
                            }
                        }
                        _ => out.push(byte as char),
                    }
                }
            }
            Some(b'{') => {
                *index += 1;
                let mut fields: Vec<JsonField> = Vec::new();
                skip(bytes, index);
                if bytes.get(*index) == Some(&b'}') {
                    *index += 1;
                    return Ok(Obj(JsonObject::new()));
                }
                loop {
                    skip(bytes, index);
                    let key = match value(bytes, index)? {
                        Str(key) => key,
                        _ => return Err("Expected object key".into()),
                    };
                    skip(bytes, index);
                    if bytes.get(*index) != Some(&b':') {
                        return Err("Missing colon".into());
                    }
                    *index += 1;
                    let item = value(bytes, index)?;
                    fields.push((key, item));
                    skip(bytes, index);
                    match bytes.get(*index) {
                        Some(b'}') => {
                            *index += 1;
                            break;
                        }
                        Some(b',') => *index += 1,
                        _ => return Err("Missing comma".into()),
                    }
                }
                Ok(Obj(fields.into_iter().collect()))
            }
            Some(b'[') => {
                *index += 1;
                let mut items = Vec::new();
                skip(bytes, index);
                if bytes.get(*index) == Some(&b']') {
                    *index += 1;
                    return Ok(Arr(items));
                }
                loop {
                    items.push(value(bytes, index)?);
                    skip(bytes, index);
                    match bytes.get(*index) {
                        Some(b']') => {
                            *index += 1;
                            break;
                        }
                        Some(b',') => *index += 1,
                        _ => return Err("Missing comma".into()),
                    }
                }
                Ok(Arr(items))
            }
            Some(b't') => {
                *index += 3;
                Ok(Bool(true))
            }
            Some(b'f') => {
                *index += 5;
                Ok(Bool(false))
            }
            Some(b'n') => {
                *index += 4;
                Ok(Null)
            }
            Some(_) => {
                let start = *index;
                while *index < bytes.len() && matches!(bytes[*index], b'-' | b'0'..=b'9' | b'.' | b'e' | b'E' | b'+') {
                    *index += 1;
                }
                let token = std::str::from_utf8(&bytes[start..*index]).map_err(|_| "Invalid number")?;
                if token.is_empty() {
                    return Err("Invalid number".into());
                }
                Ok(Num(token.to_string()))
            }
            None => Err("Unexpected end of input".into()),
        }
    }
    let mut index = 0usize;
    let result = value(bytes, &mut index)?;
    skip(bytes, &mut index);
    if index != bytes.len() {
        return Err("Trailing input".into());
    }
    Ok(result)
}

/// SHA-256 used by the shared REA helpers in this fixture.
mod self_build {
    pub fn sha256(bytes: &[u8]) -> String {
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
        let mut state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];
        let mut message = bytes.to_vec();
        let length = (bytes.len() as u64) * 8;
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        message.extend_from_slice(&length.to_be_bytes());
        for block in message.chunks(64) {
            let mut w = [0u32; 64];
            for index in 0..16 {
                w[index] = u32::from_be_bytes([block[index * 4], block[index * 4 + 1], block[index * 4 + 2], block[index * 4 + 3]]);
            }
            for index in 16..64 {
                let s0 = w[index - 15].rotate_right(7) ^ w[index - 15].rotate_right(18) ^ (w[index - 15] >> 3);
                let s1 = w[index - 2].rotate_right(17) ^ w[index - 2].rotate_right(19) ^ (w[index - 2] >> 10);
                w[index] = w[index - 16].wrapping_add(s0).wrapping_add(w[index - 7]).wrapping_add(s1);
            }
            let mut work = state;
            for index in 0..64 {
                let s1 = work[4].rotate_right(6) ^ work[4].rotate_right(11) ^ work[4].rotate_right(25);
                let choice = (work[4] & work[5]) ^ ((!work[4]) & work[6]);
                let temp1 = work[7].wrapping_add(s1).wrapping_add(choice).wrapping_add(K[index]).wrapping_add(w[index]);
                let s0 = work[0].rotate_right(2) ^ work[0].rotate_right(13) ^ work[0].rotate_right(22);
                let majority = (work[0] & work[1]) ^ (work[0] & work[2]) ^ (work[1] & work[2]);
                let temp2 = s0.wrapping_add(majority);
                work[7] = work[6];
                work[6] = work[5];
                work[5] = work[4];
                work[4] = work[3].wrapping_add(temp1);
                work[3] = work[2];
                work[2] = work[1];
                work[1] = work[0];
                work[0] = temp1.wrapping_add(temp2);
            }
            for index in 0..8 {
                state[index] = state[index].wrapping_add(work[index]);
            }
        }
        state.iter().map(|value| format!("{value:08x}")).collect()
    }
}

/// The shared REA helpers the binary analysis modules use.
mod rea_owned {
    use super::{Json, Json::*, obj, s, parse, Result};
    use std::path::{Path, PathBuf};
    pub fn get<'a>(v: &'a Json, k: &str) -> &'a Json {
        if let Obj(o) = v { o.get(k).unwrap_or(&Null) } else { &Null }
    }
    pub fn text<'a>(v: &'a Json, k: &str) -> &'a str { get(v,k).text().unwrap_or("") }
    pub fn num(v: &Json, k: &str) -> u64 { match get(v,k) { Num(n)|Str(n)=>n.parse().unwrap_or(0), _=>0 } }
    pub fn n(v: impl ToString) -> Json { Num(v.to_string()) }
    pub fn arr(v: &Json) -> &[Json] { if let Arr(a)=v { a } else { &[] } }
    pub fn read(path: impl AsRef<Path>) -> Result<Vec<u8>> { std::fs::read(path.as_ref()).map_err(|e|format!("{}: {e}",path.as_ref().display())) }
    pub fn read_json(path: impl AsRef<Path>) -> Result<Json> { parse(&String::from_utf8(read(path)?).map_err(|e|e.to_string())?) }
    pub fn write(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> Result<()> { std::fs::write(path.as_ref(),bytes).map_err(|e|format!("{}: {e}",path.as_ref().display())) }
    pub fn hex(b: &[u8]) -> String { b.iter().map(|v|format!("{v:02x}")).collect() }
    pub fn unhex(s: &str) -> Result<Vec<u8>> {
        let s:String=s.chars().filter(|c|!c.is_ascii_whitespace() && *c!=':').collect();
        if s.len()%2!=0 || !s.is_ascii() { return Err("Hex must contain pairs of ASCII digits".into()); }
        (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(|_|"Invalid hex".into())).collect()
    }
    pub fn digest(b: &[u8]) -> String { super::self_build::sha256(b) }
    pub fn files(root: &Path) -> Result<Vec<PathBuf>> {
        let mut pending=vec![root.to_path_buf()]; let mut out=Vec::new();
        while let Some(p)=pending.pop() {
            let m=std::fs::symlink_metadata(&p).map_err(|e|format!("{}: {e}",p.display()))?;
            if m.file_type().is_symlink() { continue; }
            if m.is_dir() {
                for entry in std::fs::read_dir(&p).map_err(|e|format!("{}: {e}",p.display()))? {
                    let entry=entry.map_err(|e|format!("{}: {e}",p.display()))?;
                    if matches!(entry.file_name().to_str(),Some(".git"|"node_modules"|"target")) { continue; }
                    pending.push(entry.path());
                }
            } else if m.is_file() { out.push(p); }
        }
        out.sort(); Ok(out)
    }
}

#[path = "../core/binary_decode.rs"]
mod binary_decode;
#[path = "../core/binary_demangle.rs"]
mod binary_demangle;
#[path = "../core/binary_pseudocode.rs"]
mod binary_pseudocode;
#[path = "../core/binary_functions.rs"]
mod binary_functions;
#[path = "../core/binary_diff.rs"]
mod binary_diff;
#[path = "../core/mach_image.rs"]
mod mach_image;
#[path = "../core/mach_symbols.rs"]
mod mach_symbols;
#[path = "../core/call_sites.rs"]
mod call_sites;

/// Builds a minimal ELF64 image with an executable segment, an entry point,
/// a function symbol table and the given code.
fn build_elf(code: &[u8], helper_offset: usize) -> Vec<u8> {
    const BASE: u64 = 0x400000;
    const TEXT: usize = 0x1000;
    const SYMTAB: usize = 0x1100;
    const STRTAB: usize = 0x1200;
    const SHDRS: usize = 0x1300;
    let mut image = vec![0u8; SHDRS + 4 * 64];
    image[0..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[16..18].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[24..32].copy_from_slice(&(BASE + TEXT as u64).to_le_bytes());
    image[32..40].copy_from_slice(&64u64.to_le_bytes());
    image[40..48].copy_from_slice(&(SHDRS as u64).to_le_bytes());
    image[48..52].copy_from_slice(&0u32.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[54..56].copy_from_slice(&56u16.to_le_bytes());
    image[56..58].copy_from_slice(&1u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    image[60..62].copy_from_slice(&4u16.to_le_bytes());
    let program = 64usize;
    image[program..program + 4].copy_from_slice(&1u32.to_le_bytes());
    image[program + 4..program + 8].copy_from_slice(&5u32.to_le_bytes());
    image[program + 8..program + 16].copy_from_slice(&(TEXT as u64).to_le_bytes());
    image[program + 16..program + 24].copy_from_slice(&(BASE + TEXT as u64).to_le_bytes());
    image[program + 24..program + 32].copy_from_slice(&(BASE + TEXT as u64).to_le_bytes());
    let segment = code.len() as u64;
    image[program + 32..program + 40].copy_from_slice(&segment.to_le_bytes());
    image[program + 40..program + 48].copy_from_slice(&segment.to_le_bytes());
    image[program + 48..program + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    image[TEXT..TEXT + code.len()].copy_from_slice(code);
    let strings = b"\0main\0helper\0";
    image[STRTAB..STRTAB + strings.len()].copy_from_slice(strings);
    let mut symbols = vec![0u8; 24];
    let mut push_symbol = |name: u32, value: u64, size: u64, out: &mut Vec<u8>| {
        out.extend_from_slice(&name.to_le_bytes());
        out.push(0x12);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    };
    push_symbol(1, BASE + TEXT as u64, helper_offset as u64, &mut symbols);
    push_symbol(6, BASE + (TEXT + helper_offset) as u64, 16, &mut symbols);
    image[SYMTAB..SYMTAB + symbols.len()].copy_from_slice(&symbols);
    let mut section = |index: usize, name: u32, kind: u32, flags: u64, address: u64, offset: u64, size: u64, link: u32, info: u32, align: u64, entsize: u64| {
        let at = SHDRS + index * 64;
        image[at..at + 4].copy_from_slice(&name.to_le_bytes());
        image[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        image[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        image[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
        image[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        image[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        image[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        image[at + 44..at + 48].copy_from_slice(&info.to_le_bytes());
        image[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
        image[at + 56..at + 64].copy_from_slice(&entsize.to_le_bytes());
    };
    section(1, 1, 1, 6, BASE + TEXT as u64, TEXT as u64, code.len() as u64, 0, 0, 16, 0);
    section(2, 2, 2, 0, 0, SYMTAB as u64, symbols.len() as u64, 3, 1, 8, 24);
    section(3, 3, 3, 0, 0, STRTAB as u64, strings.len() as u64, 0, 0, 1, 0);
    image
}

fn decode_hex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        let pair: String = bytes[index..index + 2].iter().collect();
        out.push(u8::from_str_radix(&pair, 16).expect("the fixture uses hex pairs"));
        index += 2;
    }
    out
}

fn text_of(value: &Json, key: &str) -> String {
    match value.get(key) {
        Ok(Json::Str(text)) => text.clone(),
        Ok(Json::Num(token)) => token.clone(),
        _ => String::new(),
    }
}

fn number_of(value: &Json, key: &str) -> u64 {
    match value.get(key) {
        Ok(Json::Num(token)) => token.parse().unwrap_or(0),
        Ok(Json::Str(token)) => token.parse().unwrap_or(0),
        _ => 0,
    }
}

fn array_of(value: &Json, key: &str) -> Vec<Json> {
    match value.get(key) {
        Ok(Json::Arr(items)) => items.clone(),
        _ => Vec::new(),
    }
}

struct Report {
    passed: Vec<String>,
    failed: Vec<String>,
}

impl Report {
    fn check(&mut self, name: &str, condition: bool, detail: &str) {
        if condition {
            self.passed.push(name.to_string());
        } else {
            self.failed.push(format!("{name}: {detail}"));
        }
    }
}

#[path = "twin/check_report.rs"]
mod check_report;

fn main() {
    let output = match std::env::args().nth(1) {
        Some(directory) => std::path::PathBuf::from(directory),
        None => std::env::temp_dir().join("rllm_binary_decode"),
    };
    if let Err(error) = std::fs::create_dir_all(&output) {
        println!("could not create the output directory: {error}");
        std::process::exit(1);
    }
    let mut report = Report { passed: Vec::new(), failed: Vec::new() };

    report.check("sha256-abc", rea_owned::digest(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &rea_owned::digest(b"abc"));

    let decoded = binary_decode::run("binary_decode", &obj(vec![("isa", s("x86_64")), ("hex", s("4889c8c3")), ("address", s("0x401000"))])).expect("the x86-64 decode failed");
    let instructions = array_of(&decoded, "instructions");
    report.check("x86-64-count", instructions.len() == 2, &format!("{} instructions", instructions.len()));
    let first = instructions.first().cloned().unwrap_or(Null);
    report.check("x86-64-mov", text_of(&first, "mnemonic") == "mov", &text_of(&first, "text"));
    report.check("x86-64-length", number_of(&first, "length") == 3, &text_of(&first, "text"));
    let operands = array_of(&first, "operands");
    report.check("x86-64-operand-kind", operands.first().map(|operand| text_of(operand, "kind")) == Some("register".to_string()), "the first operand is a register");
    report.check("x86-64-operand-width", operands.first().map(|operand| number_of(operand, "width")) == Some(64), "the first operand is 64 bits wide");
    let second = instructions.get(1).cloned().unwrap_or(Null);
    report.check("x86-64-ret", text_of(&second, "flow") == "return", &text_of(&second, "flow"));

    let unknown = binary_decode::run("binary_decode", &obj(vec![("isa", s("x86_64")), ("hex", s("0f0f"))])).expect("the unknown decode failed");
    let unknown_instructions = array_of(&unknown, "instructions");
    report.check("x86-64-unknown-count", unknown_instructions.len() == 2, &format!("{} instructions", unknown_instructions.len()));
    report.check("x86-64-unknown-all-data", unknown_instructions.iter().all(|instruction| text_of(instruction, "flow") == "data" && !text_of(instruction, "reason").is_empty()), "every unknown byte is data that carries a reason");
    let unknown_first = unknown_instructions.first().cloned().unwrap_or(Null);
    report.check("x86-64-unknown-flow", text_of(&unknown_first, "flow") == "data", &text_of(&unknown_first, "flow"));
    report.check("x86-64-unknown-reason", text_of(&unknown_first, "reason").contains("not in the decoded subset"), &text_of(&unknown_first, "reason"));

    let i386 = binary_decode::run("binary_decode", &obj(vec![("isa", s("i386")), ("hex", s("89c8c3"))])).expect("the i386 decode failed");
    let i386_instructions = array_of(&i386, "instructions");
    report.check("i386-mov", i386_instructions.first().map(|instruction| text_of(instruction, "mnemonic")) == Some("mov".to_string()), "the first instruction is mov");
    report.check("i386-count", i386_instructions.len() == 2, &format!("{} instructions", i386_instructions.len()));

    let aarch64 = binary_decode::run("binary_decode", &obj(vec![("isa", s("aarch64")), ("hex", s("e00301aa00400091c0035fd6")), ("address", s("0x400000"))])).expect("the AArch64 decode failed");
    let aarch64_instructions = array_of(&aarch64, "instructions");
    report.check("aarch64-count", aarch64_instructions.len() == 3, &format!("{} instructions", aarch64_instructions.len()));
    report.check("aarch64-mov", aarch64_instructions.first().map(|instruction| text_of(instruction, "mnemonic")) == Some("mov".to_string()), "the first instruction is mov");
    report.check("aarch64-add", aarch64_instructions.get(1).map(|instruction| text_of(instruction, "mnemonic")) == Some("add".to_string()), "the second instruction is add");
    let aarch64_operands = array_of(&aarch64_instructions[1], "operands");
    report.check("aarch64-immediate", aarch64_operands.get(2).map(|operand| text_of(operand, "kind")) == Some("immediate".to_string()), "the third operand is an immediate");
    report.check("aarch64-immediate-value", aarch64_operands.get(2).map(|operand| number_of(operand, "value")) == Some(16), "the immediate is 16");
    report.check("aarch64-width", aarch64_operands.first().map(|operand| number_of(operand, "width")) == Some(64), "the register is 64 bits wide");
    report.check("aarch64-ret", aarch64_instructions.get(2).map(|instruction| text_of(instruction, "flow")) == Some("return".to_string()), "the last instruction returns");

    let arm = binary_decode::run("binary_decode", &obj(vec![("isa", s("arm32")), ("hex", s("0100a0e11eff2fe1"))])).expect("the ARM32 decode failed");
    let arm_instructions = array_of(&arm, "instructions");
    report.check("arm32-count", arm_instructions.len() == 2, &format!("{} instructions", arm_instructions.len()));
    report.check("arm32-mov", arm_instructions.first().map(|instruction| text_of(instruction, "mnemonic")) == Some("mov".to_string()), "the first instruction is mov");
    report.check("arm32-bx", arm_instructions.get(1).map(|instruction| text_of(instruction, "flow")) == Some("indirect".to_string()), "the second instruction branches indirectly");

    let thumb = binary_decode::run("binary_decode", &obj(vec![("isa", s("thumb")), ("hex", s("01207047"))])).expect("the Thumb decode failed");
    let thumb_instructions = array_of(&thumb, "instructions");
    report.check("thumb-count", thumb_instructions.len() == 2, &format!("{} instructions", thumb_instructions.len()));
    report.check("thumb-mov", thumb_instructions.first().map(|instruction| text_of(instruction, "mnemonic")) == Some("mov".to_string()), "the first instruction is mov");
    report.check("thumb-length", number_of(&thumb_instructions[0], "length") == 2, "the Thumb instruction is two bytes long");
    report.check("thumb-bx", thumb_instructions.get(1).map(|instruction| text_of(instruction, "flow")) == Some("indirect".to_string()), "the second instruction branches indirectly");

    let riscv = binary_decode::run("binary_decode", &obj(vec![("isa", s("riscv64")), ("hex", s("1305150067800000"))])).expect("the RISC-V decode failed");
    let riscv_instructions = array_of(&riscv, "instructions");
    report.check("riscv-count", riscv_instructions.len() == 2, &format!("{} instructions", riscv_instructions.len()));
    report.check("riscv-addi", riscv_instructions.first().map(|instruction| text_of(instruction, "mnemonic")) == Some("addi".to_string()), "the first instruction is addi");
    report.check("riscv-jalr", riscv_instructions.get(1).map(|instruction| text_of(instruction, "mnemonic")) == Some("jalr".to_string()), "the second instruction is jalr");

    let compressed = binary_decode::run("binary_decode", &obj(vec![("isa", s("riscv64")), ("hex", s("0100"))])).expect("the compressed decode failed");
    let compressed_instructions = array_of(&compressed, "instructions");
    report.check("riscv-compressed-data", compressed_instructions.first().map(|instruction| text_of(instruction, "flow")) == Some("data".to_string()), "the compressed encoding is data");
    report.check("riscv-compressed-reason", text_of(&compressed_instructions[0], "reason").contains("compressed"), &text_of(&compressed_instructions[0], "reason"));

    let pseudocode = binary_pseudocode::run("binary_pseudocode", &obj(vec![("isa", s("x86_64")), ("hex", s("554889e54883c4105dc3")), ("address", s("0x401000")), ("name", s("sub_401000"))])).expect("the pseudocode failed");
    let signature = text_of(&pseudocode, "signature");
    report.check("pseudocode-signature", signature.starts_with("int64_t sub_401000("), &signature);
    let parameters = array_of(&pseudocode, "parameters");
    report.check("pseudocode-parameter-count", parameters.len() == 6, &format!("{} parameters", parameters.len()));
    report.check("pseudocode-parameter-type", parameters.first().map(|parameter| text_of(parameter, "type")) == Some("uint64_t".to_string()), "the first parameter is a 64-bit unsigned value");
    let statements = array_of(&pseudocode, "statements");
    report.check("pseudocode-return", statements.iter().any(|statement| statement.string().contains("return")), "the body returns");
    report.check("pseudocode-declarations", array_of(&pseudocode, "declarations").iter().any(|declaration| declaration.string().contains("uint64_t")), "the body declares a typed value");
    report.check("pseudocode-text", text_of(&pseudocode, "text").contains("sub_401000"), "the rendered function carries its name");

    let mut program = decode_hex("554889e5e8170000005bc3");
    program.resize(0x20, 0x90);
    program.extend_from_slice(&decode_hex("554889e531c05dc3"));
    let image = build_elf(&program, 0x20);
    let mut changed_program = decode_hex("554889e5e8170000005bc3");
    changed_program.resize(0x20, 0x90);
    changed_program.extend_from_slice(&decode_hex("554889e54883c4085dc3"));
    let changed_image = build_elf(&changed_program, 0x20);
    let left_path = output.join("left.elf");
    let right_path = output.join("right.elf");
    std::fs::write(&left_path, &image).expect("could not write the left image");
    std::fs::write(&right_path, &changed_image).expect("could not write the right image");

    let functions = binary_functions::run("binary_functions", &obj(vec![("path", s(left_path.to_string_lossy().as_ref()))])).expect("the function discovery failed");
    report.check("functions-format", text_of(&functions, "format") == "elf64", &text_of(&functions, "format"));
    report.check("functions-isa", text_of(&functions, "isa") == "x86_64", &text_of(&functions, "isa"));
    report.check("functions-entry", number_of(&functions, "entry") == 0x401000, &text_of(&functions, "entry"));
    let found = array_of(&functions, "functions");
    report.check("functions-count", found.len() == 2, &format!("{} functions", found.len()));
    let main_function = found.iter().find(|function| text_of(function, "name") == "main").cloned().unwrap_or(Null);
    report.check("functions-main", number_of(&main_function, "address") == 0x401000, &text_of(&main_function, "address"));
    let helper_function = found.iter().find(|function| text_of(function, "name") == "helper").cloned().unwrap_or(Null);
    report.check("functions-helper", number_of(&helper_function, "address") == 0x401020, &text_of(&helper_function, "address"));
    report.check("functions-helper-source", text_of(&helper_function, "source") == "export", &text_of(&helper_function, "source"));
    report.check("functions-report", text_of(&functions, "container_report").contains("ELF"), &text_of(&functions, "container_report"));
    report.check("functions-scanned", number_of(&functions, "scanned_bytes") > 0, &text_of(&functions, "scanned_bytes"));

    let demangled = binary_demangle::run("binary_demangle", &obj(vec![("symbols", Arr(vec![
        s("_ZN3foo3barEii"),
        s("?printf@@YAHPBDZ"),
        s("_ZN4core3fmt9Formatter3pad17h0123456789abcdefE"),
        s("main.main"),
        s("_Rxyz"),
    ]))])).expect("the demangling failed");
    let results = array_of(&demangled, "results");
    report.check("demangle-count", results.len() == 5, &format!("{} results", results.len()));
    let itanium = results.first().cloned().unwrap_or(Null);
    report.check("demangle-itanium-scheme", text_of(&itanium, "scheme") == "itanium-c++", &text_of(&itanium, "scheme"));
    report.check("demangle-itanium", text_of(&itanium, "demangled") == "foo::bar(int, int)", &text_of(&itanium, "demangled"));
    let msvc = results.get(1).cloned().unwrap_or(Null);
    report.check("demangle-msvc-scheme", text_of(&msvc, "scheme") == "msvc-c++", &text_of(&msvc, "scheme"));
    report.check("demangle-msvc", text_of(&msvc, "demangled").contains("int cdecl printf(char const *, ...)"), &text_of(&msvc, "demangled"));
    let rust = results.get(2).cloned().unwrap_or(Null);
    report.check("demangle-rust-scheme", text_of(&rust, "scheme") == "rust-legacy", &text_of(&rust, "scheme"));
    report.check("demangle-rust", text_of(&rust, "demangled") == "core::fmt::Formatter::pad", &text_of(&rust, "demangled"));
    let go = results.get(3).cloned().unwrap_or(Null);
    report.check("demangle-go-scheme", text_of(&go, "scheme") == "go", &text_of(&go, "scheme"));
    report.check("demangle-go", text_of(&go, "demangled") == "main.main", &text_of(&go, "demangled"));
    let unknown_scheme = results.get(4).cloned().unwrap_or(Null);
    report.check("demangle-unknown-scheme", text_of(&unknown_scheme, "scheme") == "rust-v0", &text_of(&unknown_scheme, "scheme"));
    report.check("demangle-unknown-empty", text_of(&unknown_scheme, "demangled").is_empty(), "the undecoded scheme has no demangled name");
    report.check("demangle-unknown-reason", !text_of(&unknown_scheme, "reason").is_empty(), "the undecoded scheme carries a reason");

    let diff = binary_diff::run("binary_diff", &obj(vec![
        ("left", obj(vec![("path", s(left_path.to_string_lossy().as_ref()))])),
        ("right", obj(vec![("path", s(right_path.to_string_lossy().as_ref()))])),
    ])).expect("the binary diff failed");
    report.check("diff-identical", number_of(&diff, "identical") == 1, &text_of(&diff, "identical"));
    report.check("diff-changed", number_of(&diff, "changed") == 1, &text_of(&diff, "changed"));
    report.check("diff-added", number_of(&diff, "added") == 0, &text_of(&diff, "added"));
    report.check("diff-removed", number_of(&diff, "removed") == 0, &text_of(&diff, "removed"));
    let changed_functions = array_of(&diff, "changed_functions");
    let changed_function = changed_functions.first().cloned().unwrap_or(Null);
    report.check("diff-changed-name", text_of(&changed_function, "name") == "helper", &text_of(&changed_function, "name"));
    let similarity: f64 = text_of(&changed_function, "similarity").parse().unwrap_or(0.0);
    report.check("diff-similarity", (similarity - 0.8).abs() < 0.001, &format!("{similarity}"));
    report.check("diff-left-format", text_of(&diff, "left_format") == "elf64", &text_of(&diff, "left_format"));

    let report_text = format!("{{\"passed\":{},\"failed\":{}}}\n", report.passed.len(), report.failed.len());
    if let Err(error) = std::fs::write(output.join("binary_decode.json"), report_text) {
        println!("could not write the report: {error}");
        std::process::exit(1);
    }
    println!("{} checks passed, {} failed", report.passed.len(), report.failed.len());
    for failure in &report.failed {
        println!("FAILED {failure}");
    }
    if !report.failed.is_empty() {
        std::process::exit(1);
    }
    let names: Vec<&str> = report.passed.iter().map(String::as_str).collect();
    check_report::publish("binary_decode", &names);
}
