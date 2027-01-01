//! Structured DEX model: identifiers, class data, code items, debug lines, and smali.
use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::Json;

pub const TOOLS: &[&str] = &[];

pub fn call(tool: &str, _args: &Json) -> Result<Json, String> {
    Err(format!(
        "{tool} is not a standalone DEX operation; Android class tools are registered on the package reader"
    ))
}

const NO_INDEX: u32 = u32::MAX;
const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_METHOD_SMALI: usize = 512 * 1024;
/// Smali text is charged per image in class-table order, so one fixed pool
/// starves every method decoded after the pool drains. The allowance grows
/// with the file and stops at an absolute ceiling; the floor keeps images
/// that fit the legacy pool on it unchanged.
const IMAGE_SMALI_FACTOR: usize = 16;
const IMAGE_SMALI_FLOOR: usize = 32 * 1024 * 1024;
const IMAGE_SMALI_CEILING: usize = 1024 * 1024 * 1024;
const MAX_TYPE_IDS: usize = 65_535;
const MAX_PROTO_IDS: usize = 65_535;
/// Owned copies of shared identifiers. Prototype text is stored once and
/// repeated on every method, so the allowance grows with the file and stops
/// at an absolute ceiling. Smali output limits do not cover these copies.
const MODEL_TEXT_FACTOR: usize = 48;
const MODEL_TEXT_FLOOR: usize = 64 * 1024;
const MODEL_TEXT_CEILING: usize = 128 * 1024 * 1024;
/// Retained instruction references are not covered by the smali text budget.
/// The allowance scales with the input and stops at an absolute ceiling so
/// repeated methods cannot multiply one code item without bound.
const MAX_IMAGE_REFS: usize = 256 * 1024 * 1024;
const MAX_DEBUG_LINES: usize = 64 * 1024 * 1024;
const MAX_CATCH_HANDLERS: usize = 65_535;
const MAX_CATCH_PAIRS: usize = 65_536;
/// Each input byte may be copied and decoded a few times. Sharing one code
/// item across many methods charges again, so that amplification stops here.
const WORK_PER_BYTE: u64 = 64;
const WORK_FLOOR: u64 = 131_072;

#[derive(Clone, Debug)]
pub struct Image {
    pub name: String,
    pub version: u32,
    pub adler_matches: bool,
    pub sha1_matches: bool,
    pub types: Vec<String>,
    pub fields: Vec<FieldId>,
    pub methods: Vec<MethodId>,
    pub classes: Vec<Class>,
}

#[derive(Clone, Debug)]
pub struct FieldId {
    pub class_desc: String,
    pub name: String,
    pub type_desc: String,
}

#[derive(Clone, Debug)]
pub struct MethodId {
    pub class_desc: String,
    pub name: String,
    pub descriptor: String,
    pub signature: String,
}

#[derive(Clone, Debug)]
pub struct Class {
    pub dotted: String,
    pub descriptor: String,
    pub access: u32,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub source: Option<String>,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub member_descriptors: Option<Vec<String>>,
    pub enclosed: bool,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub type_desc: String,
    pub java_type: String,
    pub access: u32,
    pub value: Option<StaticValue>,
    pub unsupported_value: bool,
}

#[derive(Clone, Debug)]
pub enum StaticValue {
    Boolean(bool),
    Byte(i32),
    Short(i32),
    Char(u32),
    Int(i32),
    Long(i64),
    Float(String),
    Double(String),
    String(String),
}

#[derive(Clone, Debug)]
pub struct Method {
    pub name: String,
    pub descriptor: String,
    pub signature: String,
    pub access: u32,
    pub constructor: bool,
    pub method_index: u32,
    pub registers: Option<u16>,
    pub ins_words: Option<u16>,
    pub outs: Option<u16>,
    pub tries: u16,
    pub code_units: Option<u32>,
    pub debug_lines: Vec<(u32, u32)>,
    pub smali: String,
    pub smali_status: &'static str,
    pub markers: Vec<String>,
    pub unavailable: Option<String>,
    pub refs: Vec<Ref>,
    pub refs_complete: bool,
    pub code_instructions: Vec<CodeInstruction>,
}

#[derive(Clone, Debug)]
pub struct Ref {
    pub pc: u32,
    pub opcode: &'static str,
    pub method: Option<u32>,
    pub field: Option<u32>,
    pub ty: Option<u32>,
}

/// One decoded Dalvik instruction retained as structure. The structured
/// decode this carries is the same decode the smali text is rendered from;
/// keeping it lets a consumer read the instruction stream without re-parsing
/// the smali text back into structure. `pc` is a code-unit offset into the
/// method body, `mnemonic` is the opcode-table name, `operands` is the
/// rendered operand syntax, and `width` is the instruction width in code
/// units.
#[derive(Clone, Debug)]
pub struct CodeInstruction {
    pub pc: u32,
    pub mnemonic: String,
    pub operands: String,
    pub width: usize,
}

struct Proto {
    ret: usize,
    params: Vec<usize>,
}

struct Work {
    left: u64,
    step: u32,
    deadline: Instant,
}

impl Work {
    fn for_input(len: usize) -> Self {
        let scaled = (len as u64).saturating_mul(WORK_PER_BYTE);
        let secs = 5u64.saturating_add((len as u64) / (1024 * 1024));
        Self {
            left: scaled.max(WORK_FLOOR),
            step: 0,
            deadline: Instant::now() + Duration::from_secs(secs),
        }
    }

    fn generous() -> Self {
        Self {
            left: u64::MAX / 4,
            step: 0,
            deadline: Instant::now() + Duration::from_secs(120),
        }
    }

    fn limited(left: u64) -> Self {
        Self {
            left,
            step: 0,
            deadline: Instant::now() + Duration::from_secs(120),
        }
    }

    fn expired() -> Self {
        Self {
            left: u64::MAX / 4,
            step: 31,
            deadline: Instant::now() - Duration::from_secs(1),
        }
    }

    fn charge(&mut self, cost: u64) -> Result<(), String> {
        self.step = self.step.wrapping_add(1);
        if self.step % 32 == 0 && Instant::now() >= self.deadline {
            return Err("DEX parse stopped at the work deadline".into());
        }
        if cost > self.left {
            return Err("DEX parse work budget exhausted".into());
        }
        self.left -= cost;
        Ok(())
    }
}

fn work_stopped(error: &str) -> bool {
    error.starts_with("DEX parse work budget") || error.starts_with("DEX parse stopped at the work deadline")
}

pub fn parse(name: &str, bytes: &[u8]) -> Result<Image, String> {
    if bytes.len() > MAX_FILE {
        return Err(format!("DEX member {name} exceeds 64 MiB"));
    }
    if bytes.len() < 112 || &bytes[0..4] != b"dex\n" || bytes[7] != 0 {
        return Err(format!("{name} is not a DEX file"));
    }
    if !bytes[4..7].iter().all(u8::is_ascii_digit) {
        return Err(format!("{name} has a non-decimal DEX revision"));
    }
    let version: u32 = std::str::from_utf8(&bytes[4..7]).unwrap().parse().unwrap();
    if version == 41 {
        return Err(format!("{name} is an experimental DEX container; logical classes were not decoded"));
    }
    if !(35..=40).contains(&version) {
        return Err(format!("{name} DEX revision {version:03} is not decoded"));
    }
    let be = match &bytes[40..44] {
        [0x78, 0x56, 0x34, 0x12] => false,
        [0x12, 0x34, 0x56, 0x78] => true,
        _ => return Err(format!("{name} endian tag is not a DEX tag")),
    };
    let file = File { bytes, be, version };
    if file.u32(36)? != 112 {
        return Err(format!("{name} header size is not 112"));
    }
    if file.u32(32)? as usize != bytes.len() {
        return Err(format!("{name} declared size does not match the DEX member"));
    }
    let mut work = Work::for_input(bytes.len());
    let strings = read_strings(&file, &mut work)?;
    let types = read_types(&file, &strings, &mut work)?;
    let protos = read_protos(&file, &strings, &types, &mut work)?;
    let field_ids = read_fields(&file, &strings, &types, &mut work)?;
    let method_ids = read_methods(&file, &strings, &types, &protos, &mut work)?;
    let (handles, sites) = read_runtime_links(&file, strings.len(), protos.len(), field_ids.len(), method_ids.len(), &mut work)?;
    let mut model_budget = model_text_budget(bytes.len());
    let mut modeled_fields = Vec::with_capacity(field_ids.len());
    for field in &field_ids {
        work.charge(1)?;
        modeled_fields.push(FieldId {
            class_desc: keep_text(&mut model_budget, types[field.class].clone())?,
            name: keep_text(&mut model_budget, strings[field.name].text.clone())?,
            type_desc: keep_text(&mut model_budget, types[field.ty].clone())?,
        });
    }
    let mut modeled_methods = Vec::with_capacity(method_ids.len());
    for method in &method_ids {
        work.charge(1)?;
        modeled_methods.push(MethodId {
            class_desc: keep_text(&mut model_budget, types[method.class].clone())?,
            name: keep_text(&mut model_budget, strings[method.name].text.clone())?,
            descriptor: take_descriptor(&types, &protos[method.proto], &mut model_budget)?,
            signature: take_signature(strings[method.name].as_str(), &types, &protos[method.proto], &mut model_budget)?,
        });
    }
    let mut ref_budget = reference_budget(bytes.len());
    let mut debug_budget = debug_line_budget(bytes.len());
    let classes = read_classes(
        &file,
        &strings,
        &types,
        &protos,
        &field_ids,
        &method_ids,
        &handles,
        &sites,
        &mut model_budget,
        &mut ref_budget,
        &mut debug_budget,
        &mut work,
    )?;
    Ok(Image {
        name: name.into(),
        version,
        adler_matches: adler32(&bytes[12..]) == file.u32(8)?,
        sha1_matches: sha1(&bytes[32..]) == file.bytes(12, 20)?,
        types: types.clone(),
        fields: modeled_fields,
        methods: modeled_methods,
        classes,
    })
}

pub fn descriptor_from_dotted(name: &str) -> String {
    format!("L{};", name.replace('.', "/"))
}

pub fn dotted_from_descriptor(desc: &str) -> Option<String> {
    let body = desc.strip_prefix('L')?.strip_suffix(';')?;
    if body.is_empty() || body.contains(';') { None } else { Some(body.replace('/', ".")) }
}

pub fn mentions(desc: &str, class_desc: &str) -> bool {
    let mut rest = desc;
    while let Some(next) = rest.strip_prefix('[') {
        rest = next;
    }
    rest == class_desc
}

pub fn java_type(desc: &str) -> String {
    let rank = desc.bytes().take_while(|byte| *byte == b'[').count();
    let base = &desc[rank..];
    let name = match base {
        "V" => "void",
        "Z" => "boolean",
        "B" => "byte",
        "S" => "short",
        "C" => "char",
        "I" => "int",
        "J" => "long",
        "F" => "float",
        "D" => "double",
        _ => match dotted_from_descriptor(base) {
            Some(name) => return format!("{name}{}", "[]".repeat(rank)),
            None => base,
        },
    };
    format!("{name}{}", "[]".repeat(rank))
}

struct File<'a> {
    bytes: &'a [u8],
    be: bool,
    version: u32,
}

#[derive(Clone, Debug)]
struct DexString {
    text: String,
    /// The text is already in smali-escaped form because the MUTF-8
    /// data contained an unpaired UTF-16 surrogate. Identifier checks
    /// reject that spelling; ordinary string data keeps it.
    smali_escaped: bool,
}

impl DexString {
    fn plain(text: impl Into<String>) -> Self {
        Self { text: text.into(), smali_escaped: false }
    }
    fn as_str(&self) -> &str {
        &self.text
    }
}

impl From<&str> for DexString {
    fn from(text: &str) -> Self {
        Self::plain(text)
    }
}

impl From<String> for DexString {
    fn from(text: String) -> Self {
        Self::plain(text)
    }
}

impl<'a> File<'a> {
    fn bytes(&self, at: usize, len: usize) -> Result<Vec<u8>, String> {
        let end = at.checked_add(len).ok_or_else(|| format!("DEX offset {at} length {len} overflows"))?;
        self.bytes.get(at..end).map(|bytes| bytes.to_vec()).ok_or_else(|| format!("DEX offset {at} length {len} is outside the file"))
    }
    fn u16(&self, at: usize) -> Result<u16, String> {
        let end = at.checked_add(2).ok_or_else(|| format!("DEX offset {at} is outside the file"))?;
        let bytes = self.bytes.get(at..end).ok_or_else(|| format!("DEX offset {at} is outside the file"))?;
        Ok(if self.be { u16::from_be_bytes(bytes.try_into().unwrap()) } else { u16::from_le_bytes(bytes.try_into().unwrap()) })
    }
    fn u32(&self, at: usize) -> Result<u32, String> {
        let end = at.checked_add(4).ok_or_else(|| format!("DEX offset {at} is outside the file"))?;
        let bytes = self.bytes.get(at..end).ok_or_else(|| format!("DEX offset {at} is outside the file"))?;
        Ok(if self.be { u32::from_be_bytes(bytes.try_into().unwrap()) } else { u32::from_le_bytes(bytes.try_into().unwrap()) })
    }
    fn uleb(&self, at: &mut usize) -> Result<u32, String> {
        let mut value = 0u32;
        for shift in 0..5 {
            let byte = *self.bytes.get(*at).ok_or("DEX ULEB128 is truncated")?;
            *at += 1;
            if shift == 4 && byte > 0x0f {
                return Err("DEX ULEB128 overflows 32 bits".into());
            }
            value |= u32::from(byte & 0x7f) << (shift * 7);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("DEX ULEB128 is unterminated".into())
    }
    fn sleb(&self, at: &mut usize) -> Result<i32, String> {
        let mut value = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let byte = *self.bytes.get(*at).ok_or("DEX SLEB128 is truncated")?;
            *at += 1;
            let payload = u32::from(byte & 0x7f);
            if shift == 28 {
                // Five bytes hold 35 payload bits. Only four belong to the
                // 32-bit value; the other three must repeat its sign bit.
                if byte & 0x80 != 0 {
                    return Err("DEX SLEB128 overflows 32 bits".into());
                }
                let data = payload & 0x0f;
                let unused = payload >> 4;
                let sign = data >> 3;
                let expected = if sign == 1 { 0x7 } else { 0 };
                if unused != expected {
                    return Err("DEX SLEB128 fifth byte is not a sign extension".into());
                }
                value |= data << 28;
                return Ok(value as i32);
            }
            value |= payload << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    value |= !0u32 << shift;
                }
                return Ok(value as i32);
            }
        }
        Err("DEX SLEB128 overflows 32 bits".into())
    }
}

fn simple_name_char(ch: char, version: u32) -> bool {
    match ch {
        'A'..='Z' | 'a'..='z' | '0'..='9' | '$' | '-' | '_' => true,
        _ => {
            let value = ch as u32;
            (0x00a1..=0x1fff).contains(&value)
                || (0x2010..=0x2027).contains(&value)
                || (0x2030..=0xd7ff).contains(&value)
                || (0xe000..=0xffef).contains(&value)
                || (0x10000..=0x10ffff).contains(&value)
                || (version >= 40 && matches!(value, 0x20 | 0xa0 | 0x2000..=0x200a | 0x202f))
        }
    }
}

fn valid_simple_name(text: &str, version: u32) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(ch) if simple_name_char(ch, version) => chars.all(|ch| simple_name_char(ch, version)),
        _ => false,
    }
}

fn valid_member_name(text: &str, version: u32) -> bool {
    if let Some(inner) = text.strip_prefix('<').and_then(|rest| rest.strip_suffix('>')) {
        return valid_simple_name(inner, version);
    }
    valid_simple_name(text, version)
}

fn is_class_type(text: &str, version: u32) -> bool {
    text.as_bytes().first() == Some(&b'L') && valid_type_descriptor(text, version)
}

fn is_reference_owner(text: &str, version: u32) -> bool {
    (text.as_bytes().first() == Some(&b'[') && valid_type_descriptor(text, version)) || is_class_type(text, version)
}

fn valid_type_descriptor(text: &str, version: u32) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut arrays = 0usize;
    while index < bytes.len() && bytes[index] == b'[' {
        arrays += 1;
        if arrays > 255 {
            return false;
        }
        index += 1;
    }
    if index >= bytes.len() {
        return false;
    }
    match bytes[index] {
        b'V' if arrays == 0 => index + 1 == bytes.len(),
        b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => index + 1 == bytes.len(),
        b'L' => {
            let Some(name) = text[index + 1..].strip_suffix(';') else {
                return false;
            };
            if name.is_empty() || name.starts_with('/') || name.ends_with('/') || name.contains("//") {
                return false;
            }
            name.split('/').all(|part| valid_simple_name(part, version))
        }
        _ => false,
    }
}

fn split_type_descriptor(text: &str, version: u32) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() && bytes[index] == b'[' {
        index += 1;
        if index > 255 {
            return None;
        }
    }
    if index >= bytes.len() {
        return None;
    }
    let end = if bytes[index] == b'L' {
        index + text[index..].find(';')? + 1
    } else {
        index + 1
    };
    if !valid_type_descriptor(&text[..end], version) {
        return None;
    }
    Some(&text[end..])
}

fn valid_method_descriptor(text: &str, version: u32) -> bool {
    let Some(rest) = text.strip_prefix('(') else {
        return false;
    };
    let Some((params, ret)) = rest.split_once(')') else {
        return false;
    };
    if !valid_type_descriptor(ret, version) {
        return false;
    }
    let mut rest = params;
    while !rest.is_empty() {
        match split_type_descriptor(rest, version) {
            Some(next) => rest = next,
            None => return false,
        }
    }
    true
}

struct RawField { class: usize, ty: usize, name: usize }
struct RawMethod { class: usize, proto: usize, name: usize }
struct MethodHandle { kind: u16, index: usize }
struct CallSite { handle: usize, name: usize, proto: usize }

fn read_strings(file: &File<'_>, work: &mut Work) -> Result<Vec<DexString>, String> {
    let count = file.u32(56)? as usize;
    let at = file.u32(60)? as usize;
    if count > 2_000_000 {
        return Err("DEX string count exceeds 2000000".into());
    }
    bounds(file, at, count.checked_mul(4).ok_or("DEX string table overflows")?)?;
    let mut strings = Vec::with_capacity(count);
    let mut total = 0usize;
    let mut previous: Option<Vec<u16>> = None;
    for index in 0..count {
        work.charge(1)?;
        let off = file.u32(at + index * 4)? as usize;
        let (text, units) = decode_mutf8(file, off)?;
        work.charge(units.len() as u64)?;
        if previous.as_ref().is_some_and(|prev| units.as_slice() <= prev.as_slice()) {
            return Err("DEX string ids are not sorted or unique".into());
        }
        previous = Some(units);
        total = total.checked_add(text.text.len()).ok_or("DEX string bytes overflow")?;
        if total > 32 * 1024 * 1024 {
            return Err("DEX decoded strings exceed 32 MiB".into());
        }
        strings.push(text);
    }
    Ok(strings)
}

fn mutf8(file: &File<'_>, at: usize) -> Result<DexString, String> {
    Ok(decode_mutf8(file, at)?.0)
}

fn decode_mutf8(file: &File<'_>, mut at: usize) -> Result<(DexString, Vec<u16>), String> {
    let units = file.uleb(&mut at)? as usize;
    if units > 100_000 {
        return Err("DEX string exceeds 100000 UTF-16 units".into());
    }
    let mut words = Vec::with_capacity(units);
    while words.len() < units {
        let lead = *file.bytes.get(at).ok_or("DEX MUTF-8 is truncated")?;
        at += 1;
        let unit = if lead == 0 {
            return Err("DEX MUTF-8 contains an interior NUL".into());
        } else if lead < 0x80 {
            u16::from(lead)
        } else if lead & 0xe0 == 0xc0 {
            let next = *file.bytes.get(at).ok_or("DEX MUTF-8 is truncated")?;
            at += 1;
            if next & 0xc0 != 0x80 {
                return Err("DEX MUTF-8 continuation is invalid".into());
            }
            let value = (u16::from(lead & 0x1f) << 6) | u16::from(next & 0x3f);
            if value < 0x80 && value != 0 {
                return Err("DEX MUTF-8 encoding is overlong".into());
            }
            value
        } else if lead & 0xf0 == 0xe0 {
            let end = at.checked_add(2).ok_or("DEX MUTF-8 is truncated")?;
            let pair = file.bytes.get(at..end).ok_or("DEX MUTF-8 is truncated")?;
            at += 2;
            if pair[0] & 0xc0 != 0x80 || pair[1] & 0xc0 != 0x80 {
                return Err("DEX MUTF-8 continuation is invalid".into());
            }
            let value = (u16::from(lead & 0x0f) << 12) | (u16::from(pair[0] & 0x3f) << 6) | u16::from(pair[1] & 0x3f);
            if value < 0x800 {
                return Err("DEX MUTF-8 encoding is overlong".into());
            }
            value
        } else {
            return Err("DEX MUTF-8 leading byte is invalid".into());
        };
        words.push(unit);
    }
    if file.bytes.get(at) != Some(&0) {
        return Err("DEX string is not NUL terminated".into());
    }
    let mut escaped = false;
    let mut text = String::new();
    for unit in char::decode_utf16(words.iter().copied()) {
        match unit {
            Ok(ch) if !escaped => text.push(ch),
            Ok(ch) => push_escaped(&mut text, ch),
            Err(err) => {
                if !escaped {
                    let raw = std::mem::take(&mut text);
                    text = escape_smali(&raw);
                    escaped = true;
                }
                let surrogate = err.unpaired_surrogate();
                text.push_str(&format!("\\u{surrogate:04x}"));
            }
        }
    }
    Ok((DexString { text, smali_escaped: escaped }, words))
}

fn read_types(file: &File<'_>, strings: &[DexString], work: &mut Work) -> Result<Vec<String>, String> {
    let count = file.u32(64)? as usize;
    let at = file.u32(68)? as usize;
    if count > MAX_TYPE_IDS {
        return Err("DEX type count exceeds 65535".into());
    }
    bounds(file, at, count.checked_mul(4).ok_or("DEX type table overflows")?)?;
    let mut types = Vec::with_capacity(count);
    let mut previous: Option<u32> = None;
    for index in 0..count {
        work.charge(1)?;
        let string_index = file.u32(at + index * 4)?;
        if previous.is_some_and(|prev| string_index <= prev) {
            return Err("DEX type ids are not sorted or unique".into());
        }
        previous = Some(string_index);
        let string_index = string_index as usize;
        let text = strings.get(string_index).ok_or_else(|| format!("DEX type {index} string index is outside the string table"))?;
        if text.smali_escaped {
            return Err(format!("DEX type {index} contains an unpaired surrogate"));
        }
        if !valid_type_descriptor(&text.text, file.version) {
            return Err(format!("DEX type {index} is not a type descriptor"));
        }
        types.push(text.text.clone());
    }
    Ok(types)
}

fn read_protos(file: &File<'_>, strings: &[DexString], types: &[String], work: &mut Work) -> Result<Vec<Proto>, String> {
    let count = file.u32(72)? as usize;
    let at = file.u32(76)? as usize;
    if count > MAX_PROTO_IDS {
        return Err("DEX prototype count exceeds 65535".into());
    }
    bounds(file, at, count.checked_mul(12).ok_or("DEX prototype table overflows")?)?;
    let mut protos = Vec::with_capacity(count);
    for index in 0..count {
        work.charge(1)?;
        let base = at + index * 12;
        let shorty_index = index_of(file.u32(base)? as usize, strings.len(), "prototype shorty")?;
        let shorty = &strings[shorty_index];
        if shorty.smali_escaped {
            return Err(format!("DEX prototype {index} shorty contains an unpaired surrogate"));
        }
        let ret = index_of(file.u32(base + 4)? as usize, types.len(), "return type")?;
        let params_at = file.u32(base + 8)? as usize;
        let params = type_list(file, params_at, types.len())?;
        for param in &params {
            if types[*param] == "V" {
                return Err(format!("DEX prototype {index} has a void parameter"));
            }
        }
        let mut expected = String::with_capacity(1 + params.len());
        expected.push(shorty_char(&types[ret])?);
        for param in &params {
            expected.push(shorty_char(&types[*param])?);
        }
        if shorty.text != expected {
            return Err(format!("DEX prototype {index} shorty {} does not match {expected}", shorty.text));
        }
        let proto = Proto { ret, params };
        if let Some(prev) = protos.last() {
            if !proto_follows(prev, &proto) {
                return Err("DEX prototype ids are not sorted or unique".into());
            }
        }
        protos.push(proto);
    }
    Ok(protos)
}

fn proto_follows(prev: &Proto, next: &Proto) -> bool {
    next.ret > prev.ret || (next.ret == prev.ret && next.params > prev.params)
}

fn shorty_char(desc: &str) -> Result<char, String> {
    let bytes = desc.as_bytes();
    match bytes.first().copied() {
        Some(b'[') | Some(b'L') => Ok('L'),
        Some(b'V') | Some(b'Z') | Some(b'B') | Some(b'S') | Some(b'C') | Some(b'I') | Some(b'J') | Some(b'F') | Some(b'D')
            if bytes.len() == 1 =>
        {
            Ok(bytes[0] as char)
        }
        _ => Err(format!("DEX type {desc} has no shorty form")),
    }
}

fn read_fields(file: &File<'_>, strings: &[DexString], types: &[String], work: &mut Work) -> Result<Vec<RawField>, String> {
    let count = file.u32(80)? as usize;
    let at = file.u32(84)? as usize;
    if count > 2_000_000 {
        return Err("DEX field count exceeds 2000000".into());
    }
    bounds(file, at, count.checked_mul(8).ok_or("DEX field table overflows")?)?;
    let mut fields = Vec::with_capacity(count);
    let mut previous: Option<(u32, u32, u32)> = None;
    for index in 0..count {
        work.charge(1)?;
        let base = at + index * 8;
        let name = index_of(file.u32(base + 4)? as usize, strings.len(), "field name")?;
        if strings[name].smali_escaped {
            return Err(format!("DEX field name at string index {name} contains an unpaired surrogate"));
        }
        if !valid_member_name(strings[name].as_str(), file.version) {
            return Err(format!("DEX field name at string index {name} is not a member name"));
        }
        let class = index_of(file.u16(base)? as usize, types.len(), "field class")?;
        if !is_class_type(&types[class], file.version) {
            return Err(format!("DEX field owner {} is not a class type", types[class]));
        }
        let ty = index_of(file.u16(base + 2)? as usize, types.len(), "field type")?;
        if types[ty] == "V" {
            return Err(format!("DEX field type {} is void", types[ty]));
        }
        let key = (class as u32, name as u32, ty as u32);
        if previous.is_some_and(|prev| key <= prev) {
            return Err("DEX field ids are not sorted or unique".into());
        }
        previous = Some(key);
        fields.push(RawField { class, ty, name });
        let _ = index;
    }
    Ok(fields)
}

fn read_methods(file: &File<'_>, strings: &[DexString], types: &[String], protos: &[Proto], work: &mut Work) -> Result<Vec<RawMethod>, String> {
    let count = file.u32(88)? as usize;
    let at = file.u32(92)? as usize;
    if count > 2_000_000 {
        return Err("DEX method count exceeds 2000000".into());
    }
    bounds(file, at, count.checked_mul(8).ok_or("DEX method table overflows")?)?;
    let mut methods = Vec::with_capacity(count);
    let mut previous: Option<(u32, u32, u32)> = None;
    for index in 0..count {
        work.charge(1)?;
        let base = at + index * 8;
        let name = index_of(file.u32(base + 4)? as usize, strings.len(), "method name")?;
        if strings[name].smali_escaped {
            return Err(format!("DEX method name at string index {name} contains an unpaired surrogate"));
        }
        if !valid_member_name(strings[name].as_str(), file.version) {
            return Err(format!("DEX method name at string index {name} is not a member name"));
        }
        let class = index_of(file.u16(base)? as usize, types.len(), "method class")?;
        if !is_reference_owner(&types[class], file.version) {
            return Err(format!("DEX method owner {} is not a class type", types[class]));
        }
        let proto = index_of(file.u16(base + 2)? as usize, protos.len(), "method prototype")?;
        let key = (class as u32, name as u32, proto as u32);
        if previous.is_some_and(|prev| key <= prev) {
            return Err("DEX method ids are not sorted or unique".into());
        }
        previous = Some(key);
        methods.push(RawMethod { class, proto, name });
        let _ = index;
    }
    Ok(methods)
}

fn read_runtime_links(
    file: &File<'_>,
    strings: usize,
    protos: usize,
    fields: usize,
    methods: usize,
    work: &mut Work,
) -> Result<(Vec<MethodHandle>, Vec<CallSite>), String> {
    let map_off = file.u32(52)? as usize;
    if map_off == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    if map_off % 4 != 0 || map_off.checked_add(4).ok_or("DEX map offset overflows")? > file.bytes.len() {
        return Err("DEX map offset is misaligned or outside the file".into());
    }
    let count = file.u32(map_off)? as usize;
    if count > 128 {
        return Err("DEX map entry count exceeds 128".into());
    }
    let bytes = count.checked_mul(12).ok_or("DEX map size overflows")?;
    bounds(file, map_off + 4, bytes)?;
    let mut handle_at = None;
    let mut site_at = None;
    let mut previous_offset: Option<usize> = None;
    let mut seen_kinds: HashSet<u16> = HashSet::new();
    for index in 0..count {
        work.charge(1)?;
        let base = map_off + 4 + index * 12;
        let kind = file.u16(base)?;
        let size = file.u32(base + 4)? as usize;
        let offset = file.u32(base + 8)? as usize;
        // The map walks the file section by section, so its entries run by
        // ascending offset and not by type code: a real package carries codes
        // such as 0x2001, 0x2003 and 0x2002 in that order.
        if previous_offset.is_some_and(|prev| offset < prev) {
            return Err("DEX map entries are not in file order".into());
        }
        previous_offset = Some(offset);
        if !seen_kinds.insert(kind) {
            return Err(format!("DEX map lists type 0x{kind:04x} more than once"));
        }
        match kind {
            0x0007 => site_at = Some((size, offset)),
            0x0008 => handle_at = Some((size, offset)),
            _ => {}
        }
        let _ = index;
    }
    let handles = match handle_at {
        Some((size, offset)) => read_method_handles(file, size, offset, fields, methods)?,
        None => Vec::new(),
    };
    let sites = match site_at {
        Some((size, offset)) => read_call_sites(file, size, offset, strings, protos, &handles)?,
        None => Vec::new(),
    };
    Ok((handles, sites))
}

fn read_method_handles(file: &File<'_>, size: usize, offset: usize, fields: usize, methods: usize) -> Result<Vec<MethodHandle>, String> {
    if size > 65_536 {
        return Err("DEX method-handle count exceeds 65536".into());
    }
    if offset % 4 != 0 {
        return Err("DEX method-handle offset is misaligned".into());
    }
    let bytes = size.checked_mul(8).ok_or("DEX method-handle table overflows")?;
    bounds(file, offset, bytes)?;
    let mut handles = Vec::with_capacity(size);
    for index in 0..size {
        let base = offset + index * 8;
        let kind = file.u16(base)?;
        let member = file.u16(base + 4)? as usize;
        let limit = match kind {
            0..=3 => fields,
            4..=8 => methods,
            _ => return Err(format!("DEX method handle {index} kind {kind} is invalid")),
        };
        if member >= limit {
            return Err(format!("DEX method handle {index} member is outside its table"));
        }
        handles.push(MethodHandle { kind, index: member });
    }
    Ok(handles)
}

fn read_call_sites(
    file: &File<'_>,
    size: usize,
    offset: usize,
    strings: usize,
    protos: usize,
    handles: &[MethodHandle],
) -> Result<Vec<CallSite>, String> {
    if size > 65_536 {
        return Err("DEX call-site count exceeds 65536".into());
    }
    if offset % 4 != 0 {
        return Err("DEX call-site offset is misaligned".into());
    }
    let bytes = size.checked_mul(4).ok_or("DEX call-site table overflows")?;
    bounds(file, offset, bytes)?;
    let mut sites = Vec::with_capacity(size);
    let mut previous = None;
    for index in 0..size {
        let item = file.u32(offset + index * 4)? as usize;
        if previous.is_some_and(|prev: usize| prev >= item) {
            return Err("DEX call-site offsets are not strictly ascending".into());
        }
        previous = Some(item);
        let mut cursor = item;
        let count = file.uleb(&mut cursor)? as usize;
        if count < 3 || count > 65_536 {
            return Err(format!("DEX call site {index} encoded array length is invalid"));
        }
        let handle = encoded_index(file, &mut cursor, 0x16)? as usize;
        let name = encoded_index(file, &mut cursor, 0x17)? as usize;
        let proto = encoded_index(file, &mut cursor, 0x15)? as usize;
        if handle >= handles.len() {
            return Err(format!("DEX call site {index} method handle is outside the method-handle table"));
        }
        if name >= strings {
            return Err(format!("DEX call site {index} name is outside the string table"));
        }
        if proto >= protos {
            return Err(format!("DEX call site {index} prototype is outside the prototype table"));
        }
        for _ in 3..count {
            skip_encoded(file, &mut cursor, 0)?;
        }
        sites.push(CallSite { handle, name, proto });
    }
    Ok(sites)
}

fn encoded_index(file: &File<'_>, at: &mut usize, expected: u8) -> Result<u32, String> {
    let header = *file.bytes.get(*at).ok_or("DEX encoded value is truncated")?;
    *at += 1;
    let kind = header & 0x1f;
    let arg = (header >> 5) as usize;
    if kind != expected {
        return Err(format!("DEX encoded value kind 0x{kind:02x} is not 0x{expected:02x}"));
    }
    if arg > 3 {
        return Err("DEX encoded index is wider than 4 bytes".into());
    }
    Ok(read_bytes(file, at, arg + 1)? as u32)
}

fn read_classes(
    file: &File<'_>,
    strings: &[DexString],
    types: &[String],
    protos: &[Proto],
    fields: &[RawField],
    methods: &[RawMethod],
    handles: &[MethodHandle],
    sites: &[CallSite],
    model_budget: &mut usize,
    ref_budget: &mut usize,
    debug_budget: &mut usize,
    work: &mut Work,
) -> Result<Vec<Class>, String> {
    let count = file.u32(96)? as usize;
    let at = file.u32(100)? as usize;
    if count > 1_000_000 {
        return Err("DEX class count exceeds 1000000".into());
    }
    bounds(file, at, count.checked_mul(32).ok_or("DEX class table overflows")?)?;
    let mut smali_budget = image_smali_budget(file.bytes.len());
    let mut classes = Vec::with_capacity(count);
    let mut seen_ids = HashSet::new();
    let mut seen_descriptors = HashSet::new();
    let mut defined_at = vec![None; types.len()];
    for index in 0..count {
        work.charge(1)?;
        let type_index = index_of(file.u32(at + index * 32)? as usize, types.len(), "class type")?;
        if defined_at[type_index].is_none() {
            defined_at[type_index] = Some(index);
        }
    }
    for index in 0..count {
        work.charge(1)?;
        let base = at + index * 32;
        let type_index = index_of(file.u32(base)? as usize, types.len(), "class type")?;
        let descriptor = keep_text(model_budget, types[type_index].clone())?;
        let dotted = keep_text(
            model_budget,
            dotted_from_descriptor(&descriptor).ok_or_else(|| format!("DEX class type {descriptor} is not a class descriptor"))?,
        )?;
        let access = file.u32(base + 4)?;
        let super_index = file.u32(base + 8)?;
        let superclass = if super_index == NO_INDEX {
            None
        } else {
            let raw = types.get(super_index as usize).ok_or("DEX superclass index is outside the type table")?;
            if !is_class_type(raw, file.version) {
                return Err(format!("DEX superclass {raw} is not a class type"));
            }
            let text = dotted_from_descriptor(raw).ok_or_else(|| format!("DEX superclass {raw} is not a class type"))?;
            if defined_at.get(super_index as usize).and_then(|slot| *slot).is_some_and(|pos| pos >= index) {
                return Err(format!("DEX class {descriptor} superclass is not defined earlier"));
            }
            Some(keep_text(model_budget, text)?)
        };
        let interface_ids = type_list(file, file.u32(base + 12)? as usize, types.len())?;
        let mut interfaces = Vec::with_capacity(interface_ids.len());
        let mut seen_interfaces = HashSet::new();
        for interface in interface_ids {
            if !seen_interfaces.insert(interface) {
                return Err(format!("DEX interface list for {descriptor} contains a duplicate"));
            }
            if interface == type_index {
                return Err(format!("DEX class {descriptor} lists itself as an interface"));
            }
            if defined_at[interface].is_some_and(|pos| pos >= index) {
                return Err(format!("DEX class {descriptor} interface is not defined earlier"));
            }
            let raw = &types[interface];
            if !is_class_type(raw, file.version) {
                return Err(format!("DEX interface {raw} is not a class type"));
            }
            let text = dotted_from_descriptor(raw).ok_or_else(|| format!("DEX interface {raw} is not a class type"))?;
            interfaces.push(keep_text(model_budget, text)?);
        }
        let source_index = file.u32(base + 16)?;
        if !seen_ids.insert(type_index) || !seen_descriptors.insert(descriptor.clone()) {
            return Err(format!("DEX class {descriptor} is defined more than once"));
        }
        let source = if source_index == NO_INDEX {
            None
        } else {
            let text = strings.get(source_index as usize).ok_or("DEX source file index is outside the string table")?;
            if text.smali_escaped {
                return Err("DEX source file name contains an unpaired surrogate".into());
            }
            if text.text.chars().any(|ch| ch.is_control()) {
                return Err("DEX source file name contains a control character".into());
            }
            Some(keep_text(model_budget, text.text.clone())?)
        };
        let annotations = file.u32(base + 20)? as usize;
        let class_data = file.u32(base + 24)? as usize;
        let static_values = file.u32(base + 28)? as usize;
        let notes = if annotations == 0 { ClassNotes::default() } else { class_notes(file, annotations, types, model_budget)? };
        let member_descriptors = notes.members;
        let (defined_fields, defined_methods) = if class_data == 0 {
            (Vec::new(), Vec::new())
        } else {
            class_data_items(file, class_data, &descriptor, strings, types, protos, fields, methods, static_values, handles, sites, &mut smali_budget, model_budget, ref_budget, debug_budget, work)?
        };
        classes.push(Class {
            dotted,
            descriptor,
            access,
            superclass,
            interfaces,
            source,
            fields: defined_fields,
            methods: defined_methods,
            member_descriptors,
            enclosed: notes.enclosed,
        });
        let _ = index;
    }
    Ok(classes)
}

fn class_data_items(
    file: &File<'_>,
    mut at: usize,
    owner: &str,
    strings: &[DexString],
    types: &[String],
    protos: &[Proto],
    fields: &[RawField],
    methods: &[RawMethod],
    static_values: usize,
    handles: &[MethodHandle],
    sites: &[CallSite],
    smali_budget: &mut usize,
    model_budget: &mut usize,
    ref_budget: &mut usize,
    debug_budget: &mut usize,
    work: &mut Work,
) -> Result<(Vec<Field>, Vec<Method>), String> {
    let static_count = file.uleb(&mut at)? as usize;
    let instance_count = file.uleb(&mut at)? as usize;
    let direct_count = file.uleb(&mut at)? as usize;
    let virtual_count = file.uleb(&mut at)? as usize;
    let field_members = static_count.checked_add(instance_count).ok_or("DEX class field count overflows")?;
    let method_members = direct_count.checked_add(virtual_count).ok_or("DEX class method count overflows")?;
    if field_members > fields.len() || method_members > methods.len() {
        return Err(format!("DEX class {owner} member counts exceed the identifier tables"));
    }
    let mut defined_fields = Vec::new();
    for count in [static_count, instance_count] {
        let mut field_index = 0u32;
        for _ in 0..count {
            let diff = file.uleb(&mut at)?;
            field_index = field_index.checked_add(diff).ok_or("DEX field index delta overflows")?;
            let access = file.uleb(&mut at)?;
            let raw = fields.get(field_index as usize).ok_or("DEX defined field index is outside the field table")?;
            if types[raw.class] != owner {
                return Err(format!("DEX field {field_index} is listed on {owner} but declared on {}", types[raw.class]));
            }
            let type_desc = keep_text(model_budget, types[raw.ty].clone())?;
            let java = java_type(&type_desc);
            let java_type = keep_text(model_budget, java)?;
            defined_fields.push(Field {
                name: keep_text(model_budget, strings[raw.name].text.clone())?,
                type_desc,
                java_type,
                access,
                value: None,
                unsupported_value: false,
            });
        }
    }
    if static_values != 0 {
        let mut cursor = static_values;
        let count = file.uleb(&mut cursor)? as usize;
        if count > static_count {
            return Err(format!("DEX class {owner} encodes more static values than static fields"));
        }
        for field in defined_fields.iter_mut().take(count) {
            match encoded_scalar(file, &mut cursor, strings, &field.type_desc, 0)? {
                Encoded::Empty => {}
                Encoded::Value(value) => field.value = Some(value),
                Encoded::Unsupported => field.unsupported_value = true,
            }
        }
    }
    let mut defined_methods = Vec::new();
    for count in [direct_count, virtual_count] {
        let mut method_index = 0u32;
        for _ in 0..count {
            let diff = file.uleb(&mut at)?;
            method_index = method_index.checked_add(diff).ok_or("DEX method index delta overflows")?;
            let access = file.uleb(&mut at)?;
            let code = file.uleb(&mut at)? as usize;
            let raw = methods.get(method_index as usize).ok_or("DEX defined method index is outside the method table")?;
            if types[raw.class] != owner {
                return Err(format!("DEX method {method_index} is listed on {owner} but declared on {}", types[raw.class]));
            }
            let name = keep_text(model_budget, strings[raw.name].text.clone())?;
            let descriptor = take_descriptor(types, &protos[raw.proto], model_budget)?;
            let signature = take_signature(&name, types, &protos[raw.proto], model_budget)?;
            let native_or_abstract = access & 0x500 != 0;
            let decoded = if code == 0 {
                Decoded::declaration(native_or_abstract)
            } else {
                let mut decoded = match decode_code(file, code, strings, types, protos, fields, methods, handles, sites, smali_budget, ref_budget, debug_budget, work) {
                    Ok(decoded) => decoded,
                    Err(error) if work_stopped(&error) => Decoded::stopped(error),
                    Err(error) => return Err(error),
                };
                if native_or_abstract {
                    decoded.status = "partial";
                    decoded.markers.push("code_offset_disagrees_with_access".into());
                    decoded.refs_complete = false;
                }
                decoded
            };
            defined_methods.push(Method {
                constructor: name == "<init>",
                name,
                descriptor,
                signature,
                access,
                method_index,
                registers: decoded.registers,
                ins_words: decoded.ins_words,
                outs: decoded.outs,
                tries: decoded.tries,
                code_units: decoded.code_units,
                debug_lines: decoded.debug_lines,
                smali: decoded.smali,
                smali_status: decoded.status,
                markers: decoded.markers,
                unavailable: decoded.unavailable,
                refs: decoded.refs,
                refs_complete: decoded.refs_complete,
                code_instructions: decoded.code_instructions,
            });
        }
    }
    Ok((defined_fields, defined_methods))
}

struct Decoded {
    registers: Option<u16>,
    ins_words: Option<u16>,
    outs: Option<u16>,
    tries: u16,
    code_units: Option<u32>,
    debug_lines: Vec<(u32, u32)>,
    smali: String,
    status: &'static str,
    markers: Vec<String>,
    unavailable: Option<String>,
    refs: Vec<Ref>,
    refs_complete: bool,
    code_instructions: Vec<CodeInstruction>,
}

impl Decoded {
    fn declaration(native_or_abstract: bool) -> Self {
        if native_or_abstract {
            Self {
                registers: None,
                ins_words: None,
                outs: None,
                tries: 0,
                code_units: None,
                debug_lines: Vec::new(),
                smali: String::new(),
                status: "complete",
                markers: Vec::new(),
                unavailable: None,
                refs: Vec::new(),
                refs_complete: true,
                code_instructions: Vec::new(),
            }
        } else {
            Self {
                registers: None,
                ins_words: None,
                outs: None,
                tries: 0,
                code_units: None,
                debug_lines: Vec::new(),
                smali: String::new(),
                status: "partial",
                markers: vec!["code_offset_missing".into()],
                unavailable: Some("DEX concrete method has a zero code offset".into()),
                refs: Vec::new(),
                refs_complete: false,
                code_instructions: Vec::new(),
            }
        }
    }

    fn stopped(reason: String) -> Self {
        Self {
            registers: None,
            ins_words: None,
            outs: None,
            tries: 0,
            code_units: None,
            debug_lines: Vec::new(),
            smali: String::new(),
            status: "partial",
            markers: vec!["decode_work_bounded".into()],
            unavailable: Some(reason),
            refs: Vec::new(),
            refs_complete: false,
            code_instructions: Vec::new(),
        }
    }
}

fn decode_code(
    file: &File<'_>,
    at: usize,
    strings: &[DexString],
    types: &[String],
    protos: &[Proto],
    fields: &[RawField],
    methods: &[RawMethod],
    handles: &[MethodHandle],
    sites: &[CallSite],
    image_budget: &mut usize,
    ref_budget: &mut usize,
    debug_budget: &mut usize,
    work: &mut Work,
) -> Result<Decoded, String> {
    let header_end = at.checked_add(16).ok_or_else(|| format!("DEX code item at {at} is misaligned or truncated"))?;
    if header_end > file.bytes.len() || at % 4 != 0 {
        return Err(format!("DEX code item at {at} is misaligned or truncated"));
    }
    let registers = file.u16(at)?;
    let ins_words = file.u16(at + 2)?;
    let outs = file.u16(at + 4)?;
    let tries = file.u16(at + 6)?;
    let debug_off = file.u32(at + 8)? as usize;
    let units = file.u32(at + 12)? as usize;
    if units > 1_000_000 {
        return Err("DEX code item exceeds 1000000 code units".into());
    }
    let insn_bytes = units.checked_mul(2).ok_or("DEX instruction bytes overflow")?;
    let insn_at = at + 16;
    if insn_at.checked_add(insn_bytes).ok_or("DEX instructions overflow")? > file.bytes.len() {
        return Err("DEX instructions extend outside the file".into());
    }
    let mut insns = Vec::with_capacity(units);
    for index in 0..units {
        work.charge(1)?;
        insns.push(file.u16(insn_at + index * 2)?);
    }
    let (mut debug_lines, debug_error, debug_bounded) = if debug_off == 0 {
        (Vec::new(), None, false)
    } else {
        match debug_info(file, debug_off, &insns, debug_budget, work) {
            Ok((lines, bounded)) => (lines, None, bounded),
            Err(error) if work_stopped(&error) => return Err(error),
            Err(error) => (Vec::new(), Some(error), false),
        }
    };
    let names = Names { strings, types, protos, fields, methods, handles, sites, version: file.version };
    let allowance = (*image_budget).min(MAX_METHOD_SMALI);
    let mut method_budget = allowance;
    let header = format!(".registers {registers}\n");
    let header_omitted = if header.len() > method_budget {
        method_budget = 0;
        true
    } else {
        method_budget -= header.len();
        false
    };
    let walked = match walk_insns(&insns, &names, &debug_lines, &mut method_budget, ref_budget, registers, work) {
        Err(error) if work_stopped(&error) => return Err(error),
        walked => walked,
    };
    let catch_result = if tries == 0 {
        Ok((String::new(), false))
    } else {
        catch_text(file, insn_at, &insns, tries, types, &mut method_budget)
    };
    *image_budget = image_budget.saturating_sub(allowance.saturating_sub(method_budget));
    let mut markers = Vec::new();
    let mut status = "complete";
    if let Some(error) = &debug_error {
        markers.push(format!("debug_info_unreadable: {error}"));
        status = "partial";
    }
    if debug_bounded {
        markers.push("debug_lines_bounded".into());
        status = "partial";
    }
    let (catch_body, catch_bounded) = match catch_result {
        Ok((text, bounded)) => (text, bounded),
        Err(error) => {
            markers.push(format!("catch_handlers_unreadable: {error}"));
            status = "partial";
            (String::new(), false)
        }
    };
    let catch_failed = catch_body.is_empty() && markers.iter().any(|marker| marker.starts_with("catch_handlers_unreadable"));
    let (body, refs, code_instructions, mut refs_complete, unavailable) = match walked {
        Ok(walked) => {
            if walked.bounded || catch_bounded || header_omitted {
                markers.push("smali_output_bounded".into());
                status = "partial";
            }
            if walked.refs_bounded {
                markers.push("reference_output_bounded".into());
                status = "partial";
            }
            if !walked.semantic.is_empty() {
                markers.extend(walked.semantic);
                status = "partial";
            }
            let refs_done = !walked.refs_bounded && !markers.iter().any(|marker| marker == "register_out_of_range" || marker == "branch_target_out_of_range");
            (walked.body, walked.refs, walked.code_instructions, refs_done, None)
        }
        Err(error) => {
            if catch_bounded || header_omitted {
                markers.push("smali_output_bounded".into());
            }
            markers.push("disassembly_incomplete".into());
            status = "partial";
            (String::new(), Vec::new(), Vec::new(), false, Some(error))
        }
    };
    if catch_failed {
        refs_complete = false;
    }
    if ins_words > registers {
        markers.push("incoming_words_exceed_registers".into());
        status = "partial";
        refs_complete = false;
    }
    let mut smali = String::new();
    if !body.is_empty() || unavailable.is_none() {
        if !header_omitted {
            smali.push_str(&header);
        }
        for (pc, line) in &debug_lines {
            let _ = pc;
            let _ = line;
        }
        smali.push_str(&body);
        if !catch_body.is_empty() {
            smali.push_str(&catch_body);
        }
    }
    debug_lines.sort_by_key(|(pc, _)| *pc);
    Ok(Decoded {
        registers: Some(registers),
        ins_words: Some(ins_words),
        outs: Some(outs),
        tries,
        code_units: Some(units as u32),
        debug_lines,
        smali,
        status,
        markers,
        unavailable,
        refs,
        refs_complete,
        code_instructions,
    })
}

struct Names<'a> {
    strings: &'a [DexString],
    types: &'a [String],
    protos: &'a [Proto],
    fields: &'a [RawField],
    methods: &'a [RawMethod],
    handles: &'a [MethodHandle],
    sites: &'a [CallSite],
    version: u32,
}

struct Walk {
    body: String,
    refs: Vec<Ref>,
    bounded: bool,
    refs_bounded: bool,
    semantic: Vec<String>,
    code_instructions: Vec<CodeInstruction>,
}

fn append_smali(body: &mut String, budget: &mut usize, bounded: &mut bool, text: &str) {
    if *bounded {
        return;
    }
    if text.len() > *budget {
        let note = "    # smali text stopped at the output bound\n";
        if note.len() <= *budget {
            body.push_str(note);
            *budget -= note.len();
        }
        *budget = 0;
        *bounded = true;
        return;
    }
    body.push_str(text);
    *budget -= text.len();
}

fn walk_insns(
    insns: &[u16],
    names: &Names<'_>,
    lines: &[(u32, u32)],
    budget: &mut usize,
    ref_budget: &mut usize,
    registers: u16,
    work: &mut Work,
) -> Result<Walk, String> {
    let starts = instruction_starts(insns, work)?;
    let mut pc = 0usize;
    let mut body = String::new();
    let mut refs = Vec::new();
    let mut code_instructions = Vec::new();
    let mut line_at = 0usize;
    let mut bounded = false;
    let mut refs_bounded = false;
    let mut semantic = Vec::new();
    while pc < insns.len() {
        work.charge(1)?;
        while line_at < lines.len() && lines[line_at].0 < pc as u32 {
            line_at += 1;
        }
        if line_at < lines.len() && lines[line_at].0 == pc as u32 {
            append_smali(&mut body, budget, &mut bounded, &format!("    .line {}\n", lines[line_at].1));
            line_at += 1;
        }
        if matches!(insns[pc], 0x0100 | 0x0200 | 0x0300) {
            pc = payload(insns, pc, &mut body, budget, &mut bounded, work)?;
            continue;
        }
        let start = pc;
        let opcode = insns[pc] as u8;
        let spec = opcode_spec(opcode).ok_or_else(|| format!("DEX opcode 0x{opcode:02x} at code unit {pc} is not decoded"))?;
        if names.version < opcode_min_revision(opcode) {
            note_semantic(&mut semantic, "opcode_revision");
        }
        let limit = if bounded { 0 } else { budget.saturating_sub(24) };
        let (text, next, reference, skipped) = decode_insn(insns, pc, spec, names, limit)?;
        if next <= pc || next > insns.len() {
            return Err(format!("DEX instruction at code unit {pc} has an invalid width"));
        }
        note_registers(insns, pc, spec, registers, &mut semantic);
        note_branch(insns, pc, spec, &starts, &mut semantic);
        // A skipped instruction renders no text and is dropped from the smali
        // stream; the structured stream drops it too, so every retained
        // CodeInstruction corresponds one-to-one with a smali instruction
        // line of the same decode.
        if !bounded && !skipped {
            let operands = match text.strip_prefix(spec.name) {
                Some(rest) => rest.trim_start().to_string(),
                None => String::new(),
            };
            code_instructions.push(CodeInstruction {
                pc: start as u32,
                mnemonic: spec.name.to_string(),
                operands,
                width: next - start,
            });
        }
        if !bounded {
            if skipped {
                bounded = true;
            } else {
                append_smali(&mut body, budget, &mut bounded, &format!("    # {start:04x}\n    {text}\n"));
            }
        }
        if let Some(reference) = reference {
            if !refs_bounded {
                if charge(ref_budget, std::mem::size_of::<Ref>()) {
                    refs.push(reference);
                } else {
                    refs_bounded = true;
                }
            }
        }
        pc = next;
    }
    Ok(Walk { body, refs, bounded, refs_bounded, semantic, code_instructions })
}

fn instruction_starts(insns: &[u16], work: &mut Work) -> Result<Vec<u8>, String> {
    let mut starts = vec![0u8; insns.len()];
    let mut pc = 0usize;
    while pc < insns.len() {
        work.charge(1)?;
        if matches!(insns[pc], 0x0100 | 0x0200 | 0x0300) {
            starts[pc] = 2;
            pc = payload_end(insns, pc)?;
            continue;
        }
        let opcode = insns[pc] as u8;
        let spec = opcode_spec(opcode).ok_or_else(|| format!("DEX opcode 0x{opcode:02x} at code unit {pc} is not decoded"))?;
        let need = insn_width(spec.format);
        let next = pc.checked_add(need).ok_or_else(|| format!("DEX instruction at code unit {pc} has an invalid width"))?;
        if next > insns.len() {
            return Err(format!("DEX instruction {} at code unit {pc} is truncated", spec.name));
        }
        starts[pc] = 1;
        pc = next;
    }
    Ok(starts)
}

fn insn_width(format: Format) -> usize {
    match format {
        Format::Op | Format::Reg | Format::RegReg | Format::RegLit4 | Format::Off8 => 1,
        Format::Off16 | Format::RegWide | Format::RegOff16 | Format::RegLit16 | Format::RegHigh | Format::RegIndex
            | Format::RegRegReg | Format::RegRegLit8 | Format::RegRegOff | Format::RegRegLit16 | Format::RegRegIndex => 2,
        Format::Off32 | Format::RegRegWide | Format::RegLit32 | Format::RegOff32 | Format::RegIndex32 | Format::Invoke | Format::InvokeRange => 3,
        Format::Poly | Format::PolyRange => 4,
        Format::Lit64 => 5,
    }
}

fn note_semantic(markers: &mut Vec<String>, marker: &str) {
    if !markers.iter().any(|item| item == marker) {
        markers.push(marker.into());
    }
}

fn note_reg(markers: &mut Vec<String>, registers: u16, reg: u32, wide: bool) {
    let last = if wide { reg.saturating_add(1) } else { reg };
    if last >= u32::from(registers) {
        note_semantic(markers, "register_out_of_range");
    }
}

fn note_registers(insns: &[u16], pc: usize, spec: Spec, registers: u16, markers: &mut Vec<String>) {
    let word = insns[pc];
    let aa = u32::from(word >> 8);
    let a4 = u32::from((word >> 8) & 0xf);
    let b4 = u32::from(word >> 12);
    match spec.format {
        Format::Op | Format::Off8 | Format::Off16 | Format::Off32 => {}
        Format::Reg => note_reg(markers, registers, aa, matches!(word as u8, 0x0b | 0x10)),
        Format::RegLit4 | Format::RegRegOff => {
            note_reg(markers, registers, a4, false);
            if spec.format == Format::RegRegOff {
                note_reg(markers, registers, b4, false);
            }
        }
        Format::RegReg => {
            let (wide_a, wide_b) = regreg_widths(word as u8);
            note_reg(markers, registers, a4, wide_a);
            note_reg(markers, registers, b4, wide_b);
        }
        Format::RegWide => {
            let other = u32::from(insns[pc + 1]);
            let wide = (word as u8) == 0x05;
            note_reg(markers, registers, aa, wide);
            note_reg(markers, registers, other, wide);
        }
        Format::RegOff16 | Format::RegIndex32 | Format::RegOff32 => note_reg(markers, registers, aa, false),
        Format::RegIndex => note_reg(markers, registers, aa, matches!(word as u8, 0x61 | 0x68)),
        Format::RegLit16 => note_reg(markers, registers, aa, (word as u8) == 0x16),
        Format::RegHigh => note_reg(markers, registers, aa, (word as u8) == 0x19),
        Format::RegLit32 => note_reg(markers, registers, aa, (word as u8) == 0x17),
        Format::Lit64 => note_reg(markers, registers, aa, true),
        Format::RegRegReg => {
            let second = insns[pc + 1];
            let (wide_a, wide_b, wide_c) = regregreg_widths(word as u8);
            note_reg(markers, registers, aa, wide_a);
            note_reg(markers, registers, u32::from(second & 0xff), wide_b);
            note_reg(markers, registers, u32::from(second >> 8), wide_c);
        }
        Format::RegRegLit8 => {
            note_reg(markers, registers, aa, false);
            note_reg(markers, registers, u32::from(insns[pc + 1] & 0xff), false);
        }
        Format::RegRegLit16 => {
            note_reg(markers, registers, a4, false);
            note_reg(markers, registers, b4, false);
        }
        Format::RegRegIndex => {
            let wide_a = matches!(word as u8, 0x53 | 0x5a);
            note_reg(markers, registers, a4, wide_a);
            note_reg(markers, registers, b4, false);
        }
        Format::RegRegWide => {
            let wide = (word as u8) == 0x06;
            note_reg(markers, registers, u32::from(insns[pc + 1]), wide);
            note_reg(markers, registers, u32::from(insns[pc + 2]), wide);
        }
        Format::Invoke | Format::Poly => {
            let count = b4 as usize;
            let packed = insns[pc + 2];
            let from_packed = count.min(4);
            for index in 0..from_packed {
                note_reg(markers, registers, u32::from((packed >> (4 * index)) & 0xf), false);
            }
            if count == 5 {
                note_reg(markers, registers, a4, false);
            }
            if count > 5 {
                note_semantic(markers, "register_out_of_range");
            }
        }
        Format::InvokeRange | Format::PolyRange => {
            let count = aa;
            let first = u32::from(insns[pc + 2]);
            if count > 0 {
                let last = first.saturating_add(count - 1);
                note_reg(markers, registers, first, false);
                note_reg(markers, registers, last, false);
            }
        }
    }
    let _ = spec;
}

fn regreg_widths(opcode: u8) -> (bool, bool) {
    match opcode {
        0x04 | 0x7d | 0x7e | 0x80 | 0x86 | 0x8b | 0xbb..=0xc2 | 0xcb..=0xcf => (true, true),
        0x81 | 0x83 | 0x88 | 0x89 | 0xc3 | 0xc4 | 0xc5 => (true, false),
        0x84 | 0x85 | 0x8a | 0x8c => (false, true),
        _ => (false, false),
    }
}

fn regregreg_widths(opcode: u8) -> (bool, bool, bool) {
    match opcode {
        0x2f | 0x30 | 0x31 => (false, true, true),
        0x45 | 0x4c => (true, false, false),
        0x9b..=0xa2 | 0xab..=0xaf => (true, true, true),
        0xa3 | 0xa4 | 0xa5 => (true, true, false),
        _ => (false, false, false),
    }
}

fn note_branch(insns: &[u16], pc: usize, spec: Spec, starts: &[u8], markers: &mut Vec<String>) {
    let offset = match spec.format {
        Format::Off8 => i64::from(sign8(insns[pc] >> 8)),
        Format::Off16 | Format::RegOff16 | Format::RegRegOff => i64::from(insns[pc + 1] as i16),
        Format::Off32 | Format::RegOff32 => i64::from(wide_i32(insns, pc + 1)),
        _ => return,
    };
    let Some(target) = (pc as i64).checked_add(offset).and_then(|value| usize::try_from(value).ok()) else {
        note_semantic(markers, "branch_target_out_of_range");
        return;
    };
    if spec.format == Format::RegOff32 {
        let expected = match insns[pc] as u8 {
            0x26 => 0x0300,
            0x2b => 0x0100,
            0x2c => 0x0200,
            _ => 0,
        };
        let aligned = target % 2 == 0;
        let payload_ok = aligned && target < insns.len() && starts.get(target) == Some(&2) && insns[target] == expected;
        if !payload_ok {
            note_semantic(markers, "branch_target_out_of_range");
            return;
        }
        if expected == 0x0100 || expected == 0x0200 {
            note_switch_targets(insns, pc, target, starts, markers);
        }
        return;
    }
    if target >= insns.len() || starts.get(target) != Some(&1) {
        note_semantic(markers, "branch_target_out_of_range");
    }
}

fn note_switch_targets(insns: &[u16], switch_pc: usize, payload: usize, starts: &[u8], markers: &mut Vec<String>) {
    let size = insns.get(payload + 1).copied().unwrap_or(0) as usize;
    let base = if insns[payload] == 0x0100 { payload + 4 } else { payload + 2 + size * 2 };
    for index in 0..size {
        let at = base + index * 2;
        if at + 1 >= insns.len() {
            note_semantic(markers, "branch_target_out_of_range");
            return;
        }
        let offset = i64::from(wide_i32(insns, at));
        let Some(target) = (switch_pc as i64).checked_add(offset).and_then(|value| usize::try_from(value).ok()) else {
            note_semantic(markers, "branch_target_out_of_range");
            return;
        };
        if target >= insns.len() || starts.get(target) != Some(&1) {
            note_semantic(markers, "branch_target_out_of_range");
            return;
        }
    }
}

fn payload_end(insns: &[u16], pc: usize) -> Result<usize, String> {
    let ident = *insns.get(pc).ok_or("DEX payload is truncated")?;
    if ident == 0x0100 {
        let size = *insns.get(pc + 1).ok_or("packed-switch payload is truncated")? as usize;
        let body_units = size.checked_mul(2).and_then(|n| n.checked_add(4)).ok_or("packed-switch payload overflows")?;
        let next = pc.checked_add(body_units).ok_or("packed-switch payload overflows")?;
        if next > insns.len() {
            return Err("packed-switch payload extends outside the code item".into());
        }
        return Ok(next);
    }
    if ident == 0x0200 {
        let size = *insns.get(pc + 1).ok_or("sparse-switch payload is truncated")? as usize;
        let body_units = size.checked_mul(4).and_then(|n| n.checked_add(2)).ok_or("sparse-switch payload overflows")?;
        let next = pc.checked_add(body_units).ok_or("sparse-switch payload overflows")?;
        if next > insns.len() {
            return Err("sparse-switch payload extends outside the code item".into());
        }
        return Ok(next);
    }
    let width = *insns.get(pc + 1).ok_or("array payload is truncated")? as usize;
    let size = (u32::from(*insns.get(pc + 2).ok_or("array payload is truncated")?)
        | (u32::from(*insns.get(pc + 3).ok_or("array payload is truncated")?) << 16)) as usize;
    if !matches!(width, 1 | 2 | 4 | 8) {
        return Err(format!("array payload width {width} is not 1, 2, 4, or 8"));
    }
    let bytes = size.checked_mul(width).ok_or("array payload size overflows")?;
    let data_units = bytes.div_ceil(2);
    let next = data_units.checked_add(4).and_then(|n| pc.checked_add(n)).ok_or("array payload overflows")?;
    if next > insns.len() {
        return Err("array payload extends outside the code item".into());
    }
    Ok(next)
}

fn payload(insns: &[u16], pc: usize, body: &mut String, budget: &mut usize, bounded: &mut bool, work: &mut Work) -> Result<usize, String> {
    let next = payload_end(insns, pc)?;
    work.charge(1)?;
    let ident = insns[pc];
    if ident == 0x0100 {
        let size = insns[pc + 1] as usize;
        let first = i32::from(insns[pc + 2]) | (i32::from(insns[pc + 3]) << 16);
        if !*bounded {
            let mut text = format!("    # {pc:04x}\n    .packed-switch {first:#x}");
            for index in 0..size {
                work.charge(1)?;
                if text.len() > *budget {
                    *bounded = true;
                    break;
                }
                let at = pc + 4 + index * 2;
                let target = i32::from(insns[at]) | (i32::from(insns[at + 1]) << 16);
                text.push_str(&format!("\n        {target:+}"));
            }
            if !*bounded {
                text.push_str("\n    .end packed-switch\n");
                append_smali(body, budget, bounded, &text);
            }
        }
        return Ok(next);
    }
    if ident == 0x0200 {
        let size = insns[pc + 1] as usize;
        if !*bounded {
            let mut text = format!("    # {pc:04x}\n    .sparse-switch");
            for index in 0..size {
                work.charge(1)?;
                if text.len() > *budget {
                    *bounded = true;
                    break;
                }
                let key_at = pc + 2 + index * 2;
                let target_at = pc + 2 + size * 2 + index * 2;
                let key = i32::from(insns[key_at]) | (i32::from(insns[key_at + 1]) << 16);
                let target = i32::from(insns[target_at]) | (i32::from(insns[target_at + 1]) << 16);
                text.push_str(&format!("\n        {key:#x} -> {target:+}"));
            }
            if !*bounded {
                text.push_str("\n    .end sparse-switch\n");
                append_smali(body, budget, bounded, &text);
            }
        }
        return Ok(next);
    }
    let width = insns[pc + 1] as usize;
    let size = (u32::from(insns[pc + 2]) | (u32::from(insns[pc + 3]) << 16)) as usize;
    append_smali(body, budget, bounded, &format!("    # {pc:04x}\n    .array-data {width}\n"));
    for index in 0..size {
        work.charge(1)?;
        if *bounded {
            break;
        }
        let value = array_element(insns, pc + 4, width, index)?;
        append_smali(body, budget, bounded, &format!("        {value:#x}\n"));
    }
    append_smali(body, budget, bounded, "    .end array-data\n");
    Ok(next)
}

fn array_element(insns: &[u16], data_at: usize, width: usize, index: usize) -> Result<u64, String> {
    let start = index.checked_mul(width).ok_or("array payload element overflows")?;
    let mut value = 0u64;
    for byte_index in 0..width {
        let byte_at = start + byte_index;
        let unit = *insns.get(data_at + byte_at / 2).ok_or("array payload element is truncated")?;
        let byte = if byte_at % 2 == 0 { unit as u8 } else { (unit >> 8) as u8 };
        value |= u64::from(byte) << (8 * byte_index);
    }
    Ok(value)
}

#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    invoke: &'static str,
    format: Format,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Op, Reg, RegReg, RegLit4, Off8, Off16, RegWide, RegOff16, RegLit16, RegHigh, RegIndex,
    RegRegReg, RegRegLit8, RegRegOff, RegRegLit16, RegRegIndex, Off32, RegRegWide, RegLit32,
    RegOff32, RegIndex32, Invoke, InvokeRange, Lit64, Poly, PolyRange,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { None, String, Type, Field, Method, Site, Handle, Proto, MethodProto }

fn opcode_spec(op: u8) -> Option<Spec> {
    Some(match op {
        0x00 => spec("nop", Format::Op, Kind::None),
        0x01 => spec("move", Format::RegReg, Kind::None),
        0x02 => spec("move/from16", Format::RegWide, Kind::None),
        0x03 => spec("move/16", Format::RegRegWide, Kind::None),
        0x04 => spec("move-wide", Format::RegReg, Kind::None),
        0x05 => spec("move-wide/from16", Format::RegWide, Kind::None),
        0x06 => spec("move-wide/16", Format::RegRegWide, Kind::None),
        0x07 => spec("move-object", Format::RegReg, Kind::None),
        0x08 => spec("move-object/from16", Format::RegWide, Kind::None),
        0x09 => spec("move-object/16", Format::RegRegWide, Kind::None),
        0x0a => spec("move-result", Format::Reg, Kind::None),
        0x0b => spec("move-result-wide", Format::Reg, Kind::None),
        0x0c => spec("move-result-object", Format::Reg, Kind::None),
        0x0d => spec("move-exception", Format::Reg, Kind::None),
        0x0e => spec("return-void", Format::Op, Kind::None),
        0x0f => spec("return", Format::Reg, Kind::None),
        0x10 => spec("return-wide", Format::Reg, Kind::None),
        0x11 => spec("return-object", Format::Reg, Kind::None),
        0x12 => spec("const/4", Format::RegLit4, Kind::None),
        0x13 => spec("const/16", Format::RegLit16, Kind::None),
        0x14 => spec("const", Format::RegLit32, Kind::None),
        0x15 => spec("const/high16", Format::RegHigh, Kind::None),
        0x16 => spec("const-wide/16", Format::RegLit16, Kind::None),
        0x17 => spec("const-wide/32", Format::RegLit32, Kind::None),
        0x18 => spec("const-wide", Format::Lit64, Kind::None),
        0x19 => spec("const-wide/high16", Format::RegHigh, Kind::None),
        0x1a => spec("const-string", Format::RegIndex, Kind::String),
        0x1b => spec("const-string/jumbo", Format::RegIndex32, Kind::String),
        0x1c => spec("const-class", Format::RegIndex, Kind::Type),
        0x1d => spec("monitor-enter", Format::Reg, Kind::None),
        0x1e => spec("monitor-exit", Format::Reg, Kind::None),
        0x1f => spec("check-cast", Format::RegIndex, Kind::Type),
        0x20 => spec("instance-of", Format::RegRegIndex, Kind::Type),
        0x21 => spec("array-length", Format::RegReg, Kind::None),
        0x22 => spec("new-instance", Format::RegIndex, Kind::Type),
        0x23 => spec("new-array", Format::RegRegIndex, Kind::Type),
        0x24 => invoke("filled-new-array", "", Format::Invoke, Kind::Type),
        0x25 => invoke("filled-new-array/range", "", Format::InvokeRange, Kind::Type),
        0x26 => spec("fill-array-data", Format::RegOff32, Kind::None),
        0x27 => spec("throw", Format::Reg, Kind::None),
        0x28 => spec("goto", Format::Off8, Kind::None),
        0x29 => spec("goto/16", Format::Off16, Kind::None),
        0x2a => spec("goto/32", Format::Off32, Kind::None),
        0x2b => spec("packed-switch", Format::RegOff32, Kind::None),
        0x2c => spec("sparse-switch", Format::RegOff32, Kind::None),
        0x2d => spec("cmpl-float", Format::RegRegReg, Kind::None),
        0x2e => spec("cmpg-float", Format::RegRegReg, Kind::None),
        0x2f => spec("cmpl-double", Format::RegRegReg, Kind::None),
        0x30 => spec("cmpg-double", Format::RegRegReg, Kind::None),
        0x31 => spec("cmp-long", Format::RegRegReg, Kind::None),
        0x32 => spec("if-eq", Format::RegRegOff, Kind::None),
        0x33 => spec("if-ne", Format::RegRegOff, Kind::None),
        0x34 => spec("if-lt", Format::RegRegOff, Kind::None),
        0x35 => spec("if-ge", Format::RegRegOff, Kind::None),
        0x36 => spec("if-gt", Format::RegRegOff, Kind::None),
        0x37 => spec("if-le", Format::RegRegOff, Kind::None),
        0x38 => spec("if-eqz", Format::RegOff16, Kind::None),
        0x39 => spec("if-nez", Format::RegOff16, Kind::None),
        0x3a => spec("if-ltz", Format::RegOff16, Kind::None),
        0x3b => spec("if-gez", Format::RegOff16, Kind::None),
        0x3c => spec("if-gtz", Format::RegOff16, Kind::None),
        0x3d => spec("if-lez", Format::RegOff16, Kind::None),
        0x44 => spec("aget", Format::RegRegReg, Kind::None),
        0x45 => spec("aget-wide", Format::RegRegReg, Kind::None),
        0x46 => spec("aget-object", Format::RegRegReg, Kind::None),
        0x47 => spec("aget-boolean", Format::RegRegReg, Kind::None),
        0x48 => spec("aget-byte", Format::RegRegReg, Kind::None),
        0x49 => spec("aget-char", Format::RegRegReg, Kind::None),
        0x4a => spec("aget-short", Format::RegRegReg, Kind::None),
        0x4b => spec("aput", Format::RegRegReg, Kind::None),
        0x4c => spec("aput-wide", Format::RegRegReg, Kind::None),
        0x4d => spec("aput-object", Format::RegRegReg, Kind::None),
        0x4e => spec("aput-boolean", Format::RegRegReg, Kind::None),
        0x4f => spec("aput-byte", Format::RegRegReg, Kind::None),
        0x50 => spec("aput-char", Format::RegRegReg, Kind::None),
        0x51 => spec("aput-short", Format::RegRegReg, Kind::None),
        0x52 => spec("iget", Format::RegRegIndex, Kind::Field),
        0x53 => spec("iget-wide", Format::RegRegIndex, Kind::Field),
        0x54 => spec("iget-object", Format::RegRegIndex, Kind::Field),
        0x55 => spec("iget-boolean", Format::RegRegIndex, Kind::Field),
        0x56 => spec("iget-byte", Format::RegRegIndex, Kind::Field),
        0x57 => spec("iget-char", Format::RegRegIndex, Kind::Field),
        0x58 => spec("iget-short", Format::RegRegIndex, Kind::Field),
        0x59 => spec("iput", Format::RegRegIndex, Kind::Field),
        0x5a => spec("iput-wide", Format::RegRegIndex, Kind::Field),
        0x5b => spec("iput-object", Format::RegRegIndex, Kind::Field),
        0x5c => spec("iput-boolean", Format::RegRegIndex, Kind::Field),
        0x5d => spec("iput-byte", Format::RegRegIndex, Kind::Field),
        0x5e => spec("iput-char", Format::RegRegIndex, Kind::Field),
        0x5f => spec("iput-short", Format::RegRegIndex, Kind::Field),
        0x60 => spec("sget", Format::RegIndex, Kind::Field),
        0x61 => spec("sget-wide", Format::RegIndex, Kind::Field),
        0x62 => spec("sget-object", Format::RegIndex, Kind::Field),
        0x63 => spec("sget-boolean", Format::RegIndex, Kind::Field),
        0x64 => spec("sget-byte", Format::RegIndex, Kind::Field),
        0x65 => spec("sget-char", Format::RegIndex, Kind::Field),
        0x66 => spec("sget-short", Format::RegIndex, Kind::Field),
        0x67 => spec("sput", Format::RegIndex, Kind::Field),
        0x68 => spec("sput-wide", Format::RegIndex, Kind::Field),
        0x69 => spec("sput-object", Format::RegIndex, Kind::Field),
        0x6a => spec("sput-boolean", Format::RegIndex, Kind::Field),
        0x6b => spec("sput-byte", Format::RegIndex, Kind::Field),
        0x6c => spec("sput-char", Format::RegIndex, Kind::Field),
        0x6d => spec("sput-short", Format::RegIndex, Kind::Field),
        0x6e => invoke("invoke-virtual", "INVOKE_VIRTUAL", Format::Invoke, Kind::Method),
        0x6f => invoke("invoke-super", "INVOKE_SUPER", Format::Invoke, Kind::Method),
        0x70 => invoke("invoke-direct", "INVOKE_DIRECT", Format::Invoke, Kind::Method),
        0x71 => invoke("invoke-static", "INVOKE_STATIC", Format::Invoke, Kind::Method),
        0x72 => invoke("invoke-interface", "INVOKE_INTERFACE", Format::Invoke, Kind::Method),
        0x74 => invoke("invoke-virtual/range", "INVOKE_VIRTUAL_RANGE", Format::InvokeRange, Kind::Method),
        0x75 => invoke("invoke-super/range", "INVOKE_SUPER_RANGE", Format::InvokeRange, Kind::Method),
        0x76 => invoke("invoke-direct/range", "INVOKE_DIRECT_RANGE", Format::InvokeRange, Kind::Method),
        0x77 => invoke("invoke-static/range", "INVOKE_STATIC_RANGE", Format::InvokeRange, Kind::Method),
        0x78 => invoke("invoke-interface/range", "INVOKE_INTERFACE_RANGE", Format::InvokeRange, Kind::Method),
        0x7b => spec("neg-int", Format::RegReg, Kind::None),
        0x7c => spec("not-int", Format::RegReg, Kind::None),
        0x7d => spec("neg-long", Format::RegReg, Kind::None),
        0x7e => spec("not-long", Format::RegReg, Kind::None),
        0x7f => spec("neg-float", Format::RegReg, Kind::None),
        0x80 => spec("neg-double", Format::RegReg, Kind::None),
        0x81 => spec("int-to-long", Format::RegReg, Kind::None),
        0x82 => spec("int-to-float", Format::RegReg, Kind::None),
        0x83 => spec("int-to-double", Format::RegReg, Kind::None),
        0x84 => spec("long-to-int", Format::RegReg, Kind::None),
        0x85 => spec("long-to-float", Format::RegReg, Kind::None),
        0x86 => spec("long-to-double", Format::RegReg, Kind::None),
        0x87 => spec("float-to-int", Format::RegReg, Kind::None),
        0x88 => spec("float-to-long", Format::RegReg, Kind::None),
        0x89 => spec("float-to-double", Format::RegReg, Kind::None),
        0x8a => spec("double-to-int", Format::RegReg, Kind::None),
        0x8b => spec("double-to-long", Format::RegReg, Kind::None),
        0x8c => spec("double-to-float", Format::RegReg, Kind::None),
        0x8d => spec("int-to-byte", Format::RegReg, Kind::None),
        0x8e => spec("int-to-char", Format::RegReg, Kind::None),
        0x8f => spec("int-to-short", Format::RegReg, Kind::None),
        0x90 => spec("add-int", Format::RegRegReg, Kind::None),
        0x91 => spec("sub-int", Format::RegRegReg, Kind::None),
        0x92 => spec("mul-int", Format::RegRegReg, Kind::None),
        0x93 => spec("div-int", Format::RegRegReg, Kind::None),
        0x94 => spec("rem-int", Format::RegRegReg, Kind::None),
        0x95 => spec("and-int", Format::RegRegReg, Kind::None),
        0x96 => spec("or-int", Format::RegRegReg, Kind::None),
        0x97 => spec("xor-int", Format::RegRegReg, Kind::None),
        0x98 => spec("shl-int", Format::RegRegReg, Kind::None),
        0x99 => spec("shr-int", Format::RegRegReg, Kind::None),
        0x9a => spec("ushr-int", Format::RegRegReg, Kind::None),
        0x9b => spec("add-long", Format::RegRegReg, Kind::None),
        0x9c => spec("sub-long", Format::RegRegReg, Kind::None),
        0x9d => spec("mul-long", Format::RegRegReg, Kind::None),
        0x9e => spec("div-long", Format::RegRegReg, Kind::None),
        0x9f => spec("rem-long", Format::RegRegReg, Kind::None),
        0xa0 => spec("and-long", Format::RegRegReg, Kind::None),
        0xa1 => spec("or-long", Format::RegRegReg, Kind::None),
        0xa2 => spec("xor-long", Format::RegRegReg, Kind::None),
        0xa3 => spec("shl-long", Format::RegRegReg, Kind::None),
        0xa4 => spec("shr-long", Format::RegRegReg, Kind::None),
        0xa5 => spec("ushr-long", Format::RegRegReg, Kind::None),
        0xa6 => spec("add-float", Format::RegRegReg, Kind::None),
        0xa7 => spec("sub-float", Format::RegRegReg, Kind::None),
        0xa8 => spec("mul-float", Format::RegRegReg, Kind::None),
        0xa9 => spec("div-float", Format::RegRegReg, Kind::None),
        0xaa => spec("rem-float", Format::RegRegReg, Kind::None),
        0xab => spec("add-double", Format::RegRegReg, Kind::None),
        0xac => spec("sub-double", Format::RegRegReg, Kind::None),
        0xad => spec("mul-double", Format::RegRegReg, Kind::None),
        0xae => spec("div-double", Format::RegRegReg, Kind::None),
        0xaf => spec("rem-double", Format::RegRegReg, Kind::None),
        0xb0 => spec("add-int/2addr", Format::RegReg, Kind::None),
        0xb1 => spec("sub-int/2addr", Format::RegReg, Kind::None),
        0xb2 => spec("mul-int/2addr", Format::RegReg, Kind::None),
        0xb3 => spec("div-int/2addr", Format::RegReg, Kind::None),
        0xb4 => spec("rem-int/2addr", Format::RegReg, Kind::None),
        0xb5 => spec("and-int/2addr", Format::RegReg, Kind::None),
        0xb6 => spec("or-int/2addr", Format::RegReg, Kind::None),
        0xb7 => spec("xor-int/2addr", Format::RegReg, Kind::None),
        0xb8 => spec("shl-int/2addr", Format::RegReg, Kind::None),
        0xb9 => spec("shr-int/2addr", Format::RegReg, Kind::None),
        0xba => spec("ushr-int/2addr", Format::RegReg, Kind::None),
        0xbb => spec("add-long/2addr", Format::RegReg, Kind::None),
        0xbc => spec("sub-long/2addr", Format::RegReg, Kind::None),
        0xbd => spec("mul-long/2addr", Format::RegReg, Kind::None),
        0xbe => spec("div-long/2addr", Format::RegReg, Kind::None),
        0xbf => spec("rem-long/2addr", Format::RegReg, Kind::None),
        0xc0 => spec("and-long/2addr", Format::RegReg, Kind::None),
        0xc1 => spec("or-long/2addr", Format::RegReg, Kind::None),
        0xc2 => spec("xor-long/2addr", Format::RegReg, Kind::None),
        0xc3 => spec("shl-long/2addr", Format::RegReg, Kind::None),
        0xc4 => spec("shr-long/2addr", Format::RegReg, Kind::None),
        0xc5 => spec("ushr-long/2addr", Format::RegReg, Kind::None),
        0xc6 => spec("add-float/2addr", Format::RegReg, Kind::None),
        0xc7 => spec("sub-float/2addr", Format::RegReg, Kind::None),
        0xc8 => spec("mul-float/2addr", Format::RegReg, Kind::None),
        0xc9 => spec("div-float/2addr", Format::RegReg, Kind::None),
        0xca => spec("rem-float/2addr", Format::RegReg, Kind::None),
        0xcb => spec("add-double/2addr", Format::RegReg, Kind::None),
        0xcc => spec("sub-double/2addr", Format::RegReg, Kind::None),
        0xcd => spec("mul-double/2addr", Format::RegReg, Kind::None),
        0xce => spec("div-double/2addr", Format::RegReg, Kind::None),
        0xcf => spec("rem-double/2addr", Format::RegReg, Kind::None),
        0xd0 => spec("add-int/lit16", Format::RegRegLit16, Kind::None),
        0xd1 => spec("rsub-int", Format::RegRegLit16, Kind::None),
        0xd2 => spec("mul-int/lit16", Format::RegRegLit16, Kind::None),
        0xd3 => spec("div-int/lit16", Format::RegRegLit16, Kind::None),
        0xd4 => spec("rem-int/lit16", Format::RegRegLit16, Kind::None),
        0xd5 => spec("and-int/lit16", Format::RegRegLit16, Kind::None),
        0xd6 => spec("or-int/lit16", Format::RegRegLit16, Kind::None),
        0xd7 => spec("xor-int/lit16", Format::RegRegLit16, Kind::None),
        0xd8 => spec("add-int/lit8", Format::RegRegLit8, Kind::None),
        0xd9 => spec("rsub-int/lit8", Format::RegRegLit8, Kind::None),
        0xda => spec("mul-int/lit8", Format::RegRegLit8, Kind::None),
        0xdb => spec("div-int/lit8", Format::RegRegLit8, Kind::None),
        0xdc => spec("rem-int/lit8", Format::RegRegLit8, Kind::None),
        0xdd => spec("and-int/lit8", Format::RegRegLit8, Kind::None),
        0xde => spec("or-int/lit8", Format::RegRegLit8, Kind::None),
        0xdf => spec("xor-int/lit8", Format::RegRegLit8, Kind::None),
        0xe0 => spec("shl-int/lit8", Format::RegRegLit8, Kind::None),
        0xe1 => spec("shr-int/lit8", Format::RegRegLit8, Kind::None),
        0xe2 => spec("ushr-int/lit8", Format::RegRegLit8, Kind::None),
        0xfa => invoke("invoke-polymorphic", "INVOKE_POLYMORPHIC", Format::Poly, Kind::MethodProto),
        0xfb => invoke("invoke-polymorphic/range", "INVOKE_POLYMORPHIC_RANGE", Format::PolyRange, Kind::MethodProto),
        0xfc => invoke("invoke-custom", "INVOKE_CUSTOM", Format::Invoke, Kind::Site),
        0xfd => invoke("invoke-custom/range", "INVOKE_CUSTOM_RANGE", Format::InvokeRange, Kind::Site),
        0xfe => spec("const-method-handle", Format::RegIndex, Kind::Handle),
        0xff => spec("const-method-type", Format::RegIndex, Kind::Proto),
        _ => return None,
    })
}

fn opcode_min_revision(op: u8) -> u32 {
    match op {
        0xfa..=0xfd => 38,
        0xfe | 0xff => 39,
        _ => 35,
    }
}

fn spec(name: &'static str, format: Format, kind: Kind) -> Spec {
    Spec { name, invoke: "", format, kind }
}

fn invoke(name: &'static str, invoke: &'static str, format: Format, kind: Kind) -> Spec {
    Spec { name, invoke, format, kind }
}

fn decode_insn(insns: &[u16], pc: usize, spec: Spec, names: &Names<'_>, limit: usize) -> Result<(String, usize, Option<Ref>, bool), String> {
    let need = match spec.format {
        Format::Op | Format::Reg | Format::RegReg | Format::RegLit4 | Format::Off8 => 1,
        Format::Off16 | Format::RegWide | Format::RegOff16 | Format::RegLit16 | Format::RegHigh | Format::RegIndex
            | Format::RegRegReg | Format::RegRegLit8 | Format::RegRegOff | Format::RegRegLit16 | Format::RegRegIndex => 2,
        Format::Off32 | Format::RegRegWide | Format::RegLit32 | Format::RegOff32 | Format::RegIndex32 | Format::Invoke | Format::InvokeRange => 3,
        Format::Poly | Format::PolyRange => 4,
        Format::Lit64 => 5,
    };
    if pc + need > insns.len() {
        return Err(format!("DEX instruction {} at code unit {pc} is truncated", spec.name));
    }
    let index = match spec.format {
        Format::RegIndex | Format::RegRegIndex => Some(u32::from(insns[pc + 1])),
        Format::RegIndex32 => Some(wide_i32(insns, pc + 1) as u32),
        Format::Invoke | Format::InvokeRange | Format::Poly | Format::PolyRange => Some(u32::from(insns[pc + 1])),
        _ => None,
    };
    let reference = if spec.kind == Kind::Site {
        let index = index.ok_or("DEX invoke-custom is missing a call-site index")?;
        Some(call_site_reference(names, pc, spec.invoke, index)?)
    } else {
        index.map(|index| Ref {
            pc: pc as u32,
            opcode: spec.invoke,
            method: (spec.kind == Kind::Method || spec.kind == Kind::MethodProto).then_some(index),
            field: (spec.kind == Kind::Field).then_some(index),
            ty: (spec.kind == Kind::Type).then_some(index),
        })
    };
    if limit == 0 {
        if spec.kind == Kind::MethodProto {
            let _ = reference_text(names, Kind::Method, u32::from(insns[pc + 1]), 0)?;
            let _ = reference_text(names, Kind::Proto, u32::from(insns[pc + 3]), 0)?;
        } else if spec.kind != Kind::None {
            if let Some(index) = index {
                let _ = reference_text(names, spec.kind, index, 0)?;
            }
        }
        return Ok((String::new(), pc + need, reference, true));
    }
    let word = insns[pc];
    let a4 = (word >> 8) & 0xf;
    let b4 = word >> 12;
    let aa = word >> 8;
    let text = match spec.format {
        Format::Op => spec.name.into(),
        Format::Reg => format!("{} v{aa}", spec.name),
        Format::RegReg => format!("{} v{a4}, v{b4}", spec.name),
        Format::RegLit4 => format!("{} v{a4}, {}", spec.name, sign_nibble(b4)),
        Format::Off8 => format!("{} {:+}", spec.name, sign8(aa)),
        Format::Off16 => format!("{} {:+}", spec.name, insns[pc + 1] as i16),
        Format::RegWide => format!("{} v{aa}, v{}", spec.name, insns[pc + 1]),
        Format::RegOff16 => format!("{} v{aa}, {:+}", spec.name, insns[pc + 1] as i16),
        Format::RegLit16 => format!("{} v{aa}, {}", spec.name, insns[pc + 1] as i16),
        Format::RegHigh => {
            let half = u32::from(insns[pc + 1]);
            if (insns[pc] as u8) == 0x19 {
                format!("{} v{aa}, {:#x}", spec.name, u64::from(half) << 48)
            } else {
                format!("{} v{aa}, {:#x}", spec.name, half << 16)
            }
        }
        Format::RegIndex => {
            let (rendered, skipped) = quoted_reference(names, spec.kind, u32::from(insns[pc + 1]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} v{aa}, {rendered}", spec.name)
        }
        Format::RegRegReg => {
            let second = insns[pc + 1];
            format!("{} v{aa}, v{}, v{}", spec.name, second & 0xff, second >> 8)
        }
        Format::RegRegLit8 => {
            let second = insns[pc + 1];
            format!("{} v{aa}, v{}, {}", spec.name, second & 0xff, (second >> 8) as i8)
        }
        Format::RegRegOff => format!("{} v{a4}, v{b4}, {:+}", spec.name, insns[pc + 1] as i16),
        Format::RegRegLit16 => format!("{} v{a4}, v{b4}, {}", spec.name, insns[pc + 1] as i16),
        Format::RegRegIndex => {
            let (rendered, skipped) = quoted_reference(names, spec.kind, u32::from(insns[pc + 1]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} v{a4}, v{b4}, {rendered}", spec.name)
        }
        Format::Off32 => format!("{} {:+}", spec.name, wide_i32(insns, pc + 1)),
        Format::RegRegWide => format!("{} v{}, v{}", spec.name, insns[pc + 1], insns[pc + 2]),
        Format::RegLit32 => format!("{} v{aa}, {:#x}", spec.name, wide_i32(insns, pc + 1) as u32),
        Format::RegOff32 => format!("{} v{aa}, {:+}", spec.name, wide_i32(insns, pc + 1)),
        Format::RegIndex32 => {
            let (rendered, skipped) = quoted_reference(names, spec.kind, wide_i32(insns, pc + 1) as u32, limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} v{aa}, {rendered}", spec.name)
        }
        Format::Invoke => {
            let count = b4 as usize;
            let regs = nibble_regs(insns[pc + 2], count.min(4), (word >> 8) & 0xf, count)?;
            let (rendered, skipped) = quoted_reference(names, spec.kind, u32::from(insns[pc + 1]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} {{{}}}, {rendered}", spec.name, regs)
        }
        Format::InvokeRange => {
            let count = aa as usize;
            let first = insns[pc + 2];
            let (rendered, skipped) = quoted_reference(names, spec.kind, u32::from(insns[pc + 1]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} {{{}}}, {rendered}", spec.name, range_regs(first, count))
        }
        Format::Lit64 => format!("{} v{aa}, {:#x}", spec.name, wide_i64(insns, pc + 1)),
        Format::Poly => {
            let count = b4 as usize;
            let regs = nibble_regs(insns[pc + 2], count.min(4), (word >> 8) & 0xf, count)?;
            let (method, skipped) = quoted_reference(names, Kind::Method, u32::from(insns[pc + 1]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            let (proto, skipped) = quoted_reference(names, Kind::Proto, u32::from(insns[pc + 3]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} {{{}}}, {method}, {proto}", spec.name, regs)
        }
        Format::PolyRange => {
            let count = aa as usize;
            let (method, skipped) = quoted_reference(names, Kind::Method, u32::from(insns[pc + 1]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            let (proto, skipped) = quoted_reference(names, Kind::Proto, u32::from(insns[pc + 3]), limit)?;
            if skipped {
                return Ok((String::new(), pc + need, reference, true));
            }
            format!("{} {{{}}}, {method}, {proto}", spec.name, range_regs(insns[pc + 2], count))
        }
    };
    Ok((text, pc + need, reference, false))
}

fn quoted_reference(names: &Names<'_>, kind: Kind, index: u32, limit: usize) -> Result<(String, bool), String> {
    match reference_text(names, kind, index, limit)? {
        Some(text) => Ok((text, false)),
        None => Ok((String::new(), true)),
    }
}

fn resolve_call_site(names: &Names<'_>, index: usize) -> Result<(Option<u32>, Option<u32>, String), String> {
    let site = names.sites.get(index).ok_or("DEX call site index is outside the call-site table")?;
    let handle = names.handles.get(site.handle).ok_or("DEX call site method handle is outside the method-handle table")?;
    let (method, field, target) = match handle.kind {
        0..=3 => {
            let field = names.fields.get(handle.index).ok_or("DEX method handle field is outside the field table")?;
            let class_name = names.types.get(field.class).ok_or("DEX field class is outside the type table")?;
            let field_name = names.strings.get(field.name).ok_or("DEX field name is outside the string table")?;
            let type_name = names.types.get(field.ty).ok_or("DEX field type is outside the type table")?;
            if field_name.smali_escaped || !valid_type_descriptor(class_name, names.version) || !valid_type_descriptor(type_name, names.version) || !valid_member_name(field_name.as_str(), names.version) {
                return Err("DEX method handle field is not a valid identifier".into());
            }
            (None, Some(handle.index as u32), format!("{class_name}->{}:{type_name}", field_name.text))
        }
        4..=8 => (Some(handle.index as u32), None, method_smali_ref(names, handle.index)?),
        other => return Err(format!("DEX method handle kind {other} is invalid")),
    };
    Ok((method, field, format!("call_site@{index}, {target}")))
}

fn call_site_reference(names: &Names<'_>, pc: usize, opcode: &'static str, index: u32) -> Result<Ref, String> {
    let (method, field, _) = resolve_call_site(names, index as usize)?;
    Ok(Ref { pc: pc as u32, opcode, method, field, ty: None })
}

fn nibble_regs(packed: u16, from_packed: usize, fifth: u16, count: usize) -> Result<String, String> {
    if count > 5 {
        return Err("DEX invoke register count exceeds 5".into());
    }
    let mut regs = Vec::new();
    for index in 0..from_packed {
        regs.push((packed >> (4 * index)) & 0xf);
    }
    if count == 5 {
        regs.push(fifth);
    }
    Ok(regs.iter().map(|reg| format!("v{reg}")).collect::<Vec<_>>().join(", "))
}

fn range_regs(first: u16, count: usize) -> String {
    if count == 0 {
        String::new()
    } else if count == 1 {
        format!("v{first}")
    } else {
        format!("v{first} .. v{}", first as usize + count - 1)
    }
}

fn sign_nibble(value: u16) -> i32 {
    let value = value & 0xf;
    if value & 0x8 != 0 { i32::from(value) - 16 } else { i32::from(value) }
}

fn sign8(value: u16) -> i32 {
    value as u8 as i8 as i32
}

fn wide_i32(insns: &[u16], at: usize) -> i32 {
    i32::from(insns[at]) | (i32::from(insns[at + 1]) << 16)
}

fn wide_i64(insns: &[u16], at: usize) -> u64 {
    u64::from(insns[at])
        | (u64::from(insns[at + 1]) << 16)
        | (u64::from(insns[at + 2]) << 32)
        | (u64::from(insns[at + 3]) << 48)
}

fn reference_text(names: &Names<'_>, kind: Kind, index: u32, limit: usize) -> Result<Option<String>, String> {
    let index = index as usize;
    let version = names.version;
    Ok(match kind {
        Kind::String => {
            let raw = names.strings.get(index).ok_or("DEX string index is outside the string table")?;
            if raw.text.len().saturating_add(2) > limit {
                return Ok(None);
            }
            if raw.smali_escaped {
                Some(format!("\"{}\"", raw.text))
            } else {
                let room = limit.saturating_sub(2);
                let (escaped, truncated) = escape_smali_limited(&raw.text, room);
                if truncated {
                    return Ok(None);
                }
                Some(format!("\"{escaped}\""))
            }
        }
        Kind::Type => {
            let name = names.types.get(index).ok_or("DEX type index is outside the type table")?;
            if !valid_type_descriptor(name, version) {
                return Err("DEX type descriptor is invalid".into());
            }
            if name.len() > limit {
                return Ok(None);
            }
            Some(name.clone())
        }
        Kind::Field => {
            let field = names.fields.get(index).ok_or("DEX field index is outside the field table")?;
            let class_name = names.types.get(field.class).ok_or("DEX field class is outside the type table")?;
            let field_name = names.strings.get(field.name).ok_or("DEX field name is outside the string table")?;
            let type_name = names.types.get(field.ty).ok_or("DEX field type is outside the type table")?;
            if field_name.smali_escaped || !valid_type_descriptor(class_name, version) || !valid_type_descriptor(type_name, version) {
                return Err("DEX field type is not a type descriptor".into());
            }
            if !valid_member_name(field_name.as_str(), version) {
                return Err("DEX field name is not a member name".into());
            }
            let len = class_name.len().saturating_add(2).saturating_add(field_name.text.len()).saturating_add(1).saturating_add(type_name.len());
            if len > limit {
                return Ok(None);
            }
            Some(format!("{class_name}->{}:{type_name}", field_name.text))
        }
        Kind::Method => {
            let method = names.methods.get(index).ok_or("DEX method index is outside the method table")?;
            let class_name = names.types.get(method.class).ok_or("DEX method class is outside the type table")?;
            let name = names.strings.get(method.name).ok_or("DEX method name is outside the string table")?;
            let proto = names.protos.get(method.proto).ok_or("DEX prototype index is outside the prototype table")?;
            let desc_len = descriptor_len(names.types, proto)?;
            let len = class_name.len().saturating_add(2).saturating_add(name.text.len()).saturating_add(desc_len);
            if len > limit {
                return Ok(None);
            }
            Some(method_smali_ref(names, index)?)
        }
        Kind::Proto => {
            let proto = names.protos.get(index).ok_or("DEX prototype index is outside the prototype table")?;
            if descriptor_len(names.types, proto)? > limit {
                return Ok(None);
            }
            Some(proto_descriptor(names.types, proto)?)
        }
        Kind::Site => {
            let site = names.sites.get(index).ok_or("DEX call site index is outside the call-site table")?;
            let name = names.strings.get(site.name).ok_or("DEX call site name is outside the string table")?;
            if name.text.len() > limit {
                return Ok(None);
            }
            let target = resolve_call_site(names, index)?.2;
            if target.len() > limit {
                return Ok(None);
            }
            Some(target)
        }
        Kind::Handle => {
            let text = format!("method_handle@{index}");
            if text.len() > limit { None } else { Some(text) }
        }
        Kind::MethodProto | Kind::None => Some(String::new()),
    })
}

fn method_smali_ref(names: &Names<'_>, index: usize) -> Result<String, String> {
    let method = names.methods.get(index).ok_or("DEX method index is outside the method table")?;
    let class_name = names.types.get(method.class).ok_or("DEX method class is outside the type table")?;
    let name = names.strings.get(method.name).ok_or("DEX method name is outside the string table")?;
    if name.smali_escaped || !valid_type_descriptor(class_name, names.version) {
        return Err("DEX method class is not a type descriptor".into());
    }
    if !valid_member_name(name.as_str(), names.version) {
        return Err("DEX method name is not a member name".into());
    }
    let descriptor = proto_descriptor(names.types, &names.protos[method.proto])?;
    if !valid_method_descriptor(&descriptor, names.version) {
        return Err("DEX method descriptor is invalid".into());
    }
    Ok(format!("{class_name}->{}{descriptor}", name.text))
}

fn push_escaped(out: &mut String, ch: char) {
    match ch {
        '\\' => out.push_str("\\\\"),
        '"' => out.push_str("\\\""),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        ch if (ch as u32) < 0x20 => {
            out.push_str("\\u");
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let value = ch as u32;
            out.push(HEX[((value >> 12) & 0xf) as usize] as char);
            out.push(HEX[((value >> 8) & 0xf) as usize] as char);
            out.push(HEX[((value >> 4) & 0xf) as usize] as char);
            out.push(HEX[(value & 0xf) as usize] as char);
        }
        ch => out.push(ch),
    }
}

fn escape_piece_len(ch: char) -> usize {
    match ch {
        '\\' | '"' | '\n' | '\r' | '\t' => 2,
        ch if (ch as u32) < 0x20 => 6,
        ch => ch.len_utf8(),
    }
}

fn escape_smali_limited(text: &str, limit: usize) -> (String, bool) {
    let mut out = String::new();
    for ch in text.chars() {
        if out.len().saturating_add(escape_piece_len(ch)) > limit {
            return (out, true);
        }
        push_escaped(&mut out, ch);
    }
    (out, false)
}

fn escape_smali(text: &str) -> String {
    escape_smali_limited(text, usize::MAX).0
}

fn shift_line(line: u32, delta: i32) -> Result<u32, String> {
    let next = i64::from(line) + i64::from(delta);
    if next < 1 || next > i64::from(u32::MAX) {
        return Err(format!("DEX debug line number {next} is outside 1..4294967295"));
    }
    Ok(next as u32)
}

fn debug_address(address: u32, units: usize) -> Result<(), String> {
    if address as usize > units {
        return Err(format!("DEX debug address {address} is outside {units} code units"));
    }
    Ok(())
}

fn debug_info(file: &File<'_>, mut at: usize, insns: &[u16], retained: &mut usize, work: &mut Work) -> Result<(Vec<(u32, u32)>, bool), String> {
    let units = insns.len();
    let mut line = file.uleb(&mut at)?;
    let params = file.uleb(&mut at)? as usize;
    if params > 1024 {
        return Err("DEX debug parameter list exceeds 1024".into());
    }
    for _ in 0..params {
        let _ = file.uleb(&mut at)?;
    }
    let mut address = 0u32;
    let mut lines = Vec::new();
    let mut bounded = false;
    let stride = std::mem::size_of::<(u32, u32)>();
    for _ in 0..1_000_000 {
        work.charge(1)?;
        let opcode = *file.bytes.get(at).ok_or("DEX debug info is truncated")?;
        at += 1;
        match opcode {
            0x00 => return Ok((lines, bounded)),
            0x01 => {
                address = address.checked_add(file.uleb(&mut at)?).ok_or("DEX debug address overflows")?;
                debug_address(address, units)?;
            }
            0x02 => line = shift_line(line, file.sleb(&mut at)?)?,
            0x03 => {
                let _ = file.uleb(&mut at)?;
                let _ = file.uleb(&mut at)?;
                let _ = file.uleb(&mut at)?;
            }
            0x04 => {
                let _ = file.uleb(&mut at)?;
                let _ = file.uleb(&mut at)?;
                let _ = file.uleb(&mut at)?;
                let _ = file.uleb(&mut at)?;
            }
            0x05 | 0x06 => { let _ = file.uleb(&mut at)?; }
            0x07 | 0x08 => {}
            0x09 => { let _ = file.uleb(&mut at)?; }
            special => {
                let adjusted = u32::from(special - 0x0a);
                address = address.checked_add(adjusted / 15).ok_or("DEX debug address overflows")?;
                let delta = (adjusted % 15) as i32 - 4;
                line = shift_line(line, delta)?;
                if address as usize >= units {
                    return Err(format!("DEX debug position {address} is outside {units} code units"));
                }
                if !bounded {
                    if charge(retained, stride) {
                        lines.push((address, line));
                    } else {
                        bounded = true;
                    }
                }
            }
        }
    }
    Err("DEX debug info exceeds 1000000 opcodes".into())
}

struct CaughtHandler {
    off: usize,
    pairs: Vec<(usize, u32)>,
    catch_all: Option<u32>,
}

fn catch_text(
    file: &File<'_>,
    insn_at: usize,
    insns: &[u16],
    tries: u16,
    types: &[String],
    budget: &mut usize,
) -> Result<(String, bool), String> {
    let mut at = insn_at
        .checked_add(insns.len().checked_mul(2).ok_or("DEX instruction bytes overflow")?)
        .ok_or("DEX try list overflows")?;
    if insns.len() % 2 == 1 {
        at = at.checked_add(2).ok_or("DEX try padding overflows")?;
    }
    let list_at = at
        .checked_add(usize::from(tries).checked_mul(8).ok_or("DEX try list overflows")?)
        .ok_or("DEX try list overflows")?;
    if list_at > file.bytes.len() {
        return Err("DEX try list is outside the file".into());
    }
    let mut ranges = Vec::with_capacity(usize::from(tries));
    let mut previous_start: Option<u32> = None;
    let mut previous_end: Option<u32> = None;
    for index in 0..tries {
        let base = at + usize::from(index) * 8;
        let start = file.u32(base)?;
        let count = file.u16(base + 4)?;
        let handler = file.u16(base + 6)? as usize;
        let end = start.checked_add(u32::from(count)).ok_or_else(|| {
            format!("DEX try range at {start:#x} length {count} overflows")
        })?;
        if count == 0 || end > insns.len() as u32 {
            return Err(format!("DEX try range {start:#x}..{end:#x} is outside {} code units", insns.len()));
        }
        if let Some(prev_start) = previous_start {
            if start < prev_start {
                return Err(format!("DEX try range {start:#x} is out of order"));
            }
        }
        if let Some(prev_end) = previous_end {
            if start < prev_end {
                return Err(format!("DEX try range {start:#x}..{end:#x} overlaps an earlier range"));
            }
        }
        previous_start = Some(start);
        previous_end = Some(end);
        ranges.push((start, end, handler));
    }
    let handlers = read_handler_list(file, list_at, insns.len(), types)?;
    let mut text = String::new();
    let mut bounded = false;
    for (start, end, handler) in ranges {
        let caught = handlers.iter().find(|item| item.off == handler).ok_or_else(|| {
            format!("DEX catch handler offset {handler} is not a handler boundary")
        })?;
        for (type_index, address) in &caught.pairs {
            let name = types.get(*type_index).ok_or("DEX catch type is outside the type table")?;
            if !valid_type_descriptor(name, file.version) {
                return Err("DEX catch type is not a type descriptor".into());
            }
            if !bounded {
                let line = format!("    .catch {name} {{#{start:04x} .. #{end:04x}}} #{address:04x}\n");
                append_smali(&mut text, budget, &mut bounded, &line);
            }
        }
        if let Some(address) = caught.catch_all {
            if !bounded {
                let line = format!("    .catchall {{#{start:04x} .. #{end:04x}}} #{address:04x}\n");
                append_smali(&mut text, budget, &mut bounded, &line);
            }
        }
    }
    Ok((text, bounded))
}

fn read_handler_list(file: &File<'_>, list_at: usize, units: usize, types: &[String]) -> Result<Vec<CaughtHandler>, String> {
    let mut cursor = list_at;
    let count = file.uleb(&mut cursor)? as usize;
    if count == 0 || count > MAX_CATCH_HANDLERS {
        return Err("DEX catch handler list size is invalid".into());
    }
    let mut handlers = Vec::with_capacity(count.min(64));
    let mut pairs_total = 0usize;
    for _ in 0..count {
        let off = cursor.checked_sub(list_at).ok_or("DEX catch handler offset overflows")?;
        if off > u16::MAX as usize {
            return Err("DEX catch handler offset exceeds 65535".into());
        }
        let size = file.sleb(&mut cursor)?;
        let typed = usize::try_from(size.unsigned_abs()).unwrap_or(usize::MAX);
        if typed > MAX_CATCH_PAIRS || pairs_total.saturating_add(typed) > MAX_CATCH_PAIRS {
            return Err("DEX catch handler has too many typed entries".into());
        }
        pairs_total += typed;
        let mut pairs = Vec::with_capacity(typed);
        for _ in 0..typed {
            let type_index = file.uleb(&mut cursor)? as usize;
            let address = file.uleb(&mut cursor)?;
            if address as usize >= units {
                return Err(format!("DEX catch target {address:#x} is outside {units} code units"));
            }
            if types.get(type_index).is_none() {
                return Err("DEX catch type is outside the type table".into());
            }
            pairs.push((type_index, address));
        }
        let catch_all = if size <= 0 {
            let address = file.uleb(&mut cursor)?;
            if address as usize >= units {
                return Err(format!("DEX catch target {address:#x} is outside {units} code units"));
            }
            Some(address)
        } else {
            None
        };
        handlers.push(CaughtHandler { off, pairs, catch_all });
    }
    Ok(handlers)
}

#[derive(Default)]
struct ClassNotes {
    members: Option<Vec<String>>,
    enclosed: bool,
}

fn class_notes(file: &File<'_>, at: usize, types: &[String], model_budget: &mut usize) -> Result<ClassNotes, String> {
    if at + 16 > file.bytes.len() {
        return Err("DEX annotation directory is truncated".into());
    }
    let class_off = file.u32(at)? as usize;
    if class_off == 0 {
        return Ok(ClassNotes::default());
    }
    if class_off + 4 > file.bytes.len() {
        return Err("DEX annotation set is truncated".into());
    }
    let count = file.u32(class_off)? as usize;
    let span = count.checked_mul(4).and_then(|n| n.checked_add(4)).and_then(|n| class_off.checked_add(n));
    if count > 4096 || span.map(|end| end > file.bytes.len()).unwrap_or(true) {
        return Err("DEX class annotation set is truncated or too large".into());
    }
    let mut notes = ClassNotes::default();
    for index in 0..count {
        let ann = file.u32(class_off + 4 + index * 4)? as usize;
        if ann >= file.bytes.len() {
            return Err("DEX annotation offset is outside the file".into());
        }
        let mut cursor = ann + 1;
        let type_index = file.uleb(&mut cursor)? as usize;
        let descriptor = types.get(type_index).ok_or("DEX annotation type is outside the type table")?;
        let elements = file.uleb(&mut cursor)? as usize;
        if elements > 4096 {
            return Err("DEX annotation element count exceeds 4096".into());
        }
        let enclosing = descriptor == "Ldalvik/annotation/EnclosingClass;"
            || descriptor == "Ldalvik/annotation/EnclosingMethod;"
            || descriptor == "Ldalvik/annotation/InnerClass;";
        let members = descriptor == "Ldalvik/annotation/MemberClasses;";
        if !members {
            if enclosing {
                notes.enclosed = true;
            }
            for _ in 0..elements {
                let _ = file.uleb(&mut cursor)?;
                skip_encoded(file, &mut cursor, 0)?;
            }
            continue;
        }
        let mut found = None;
        for _ in 0..elements {
            let _name = file.uleb(&mut cursor)?;
            let value = read_encoded(file, &mut cursor, 0)?;
            if found.is_none() {
                found = Some(value);
            }
        }
        if let Some(EncodedValue::Array(items)) = found {
            let mut names = Vec::new();
            for item in items {
                if let EncodedValue::Type(index) = item {
                    names.push(keep_text(model_budget, types.get(index).cloned().ok_or("DEX member class index is outside the type table")?)?);
                }
            }
            notes.members = Some(names);
        }
    }
    Ok(notes)
}

enum Encoded { Empty, Value(StaticValue), Unsupported }
enum EncodedValue { Type(usize), Array(Vec<EncodedValue>), Other }

fn reference_type(type_desc: &str) -> bool {
    matches!(type_desc.as_bytes().first(), Some(b'L' | b'['))
}

fn static_value_matches(kind: u8, arg: usize, type_desc: &str) -> Result<(), String> {
    let typed = match kind {
        0x00 => type_desc == "B",
        0x02 => type_desc == "S",
        0x03 => type_desc == "C",
        0x04 => type_desc == "I",
        0x06 => type_desc == "J",
        0x10 => type_desc == "F",
        0x11 => type_desc == "D",
        0x17 => type_desc == "Ljava/lang/String;",
        0x1f => type_desc == "Z",
        0x1e => reference_type(type_desc),
        0x18 => type_desc == "Ljava/lang/Class;",
        0x1c => type_desc.starts_with('['),
        0x1b | 0x1d => type_desc.starts_with('L'),
        0x15 => type_desc == "Ljava/lang/invoke/MethodType;",
        0x16 => type_desc == "Ljava/lang/invoke/MethodHandle;",
        _ => false,
    };
    if !typed {
        return Err(format!("DEX static value kind 0x{kind:02x} does not match field type {type_desc}"));
    }
    let width_ok = match kind {
        0x00 | 0x1e | 0x1c | 0x1d => arg == 0,
        0x02 | 0x03 | 0x1f => arg <= 1,
        0x04 | 0x10 | 0x17 | 0x18 | 0x15 | 0x16 | 0x1b => arg <= 3,
        0x06 | 0x11 => arg <= 7,
        _ => false,
    };
    if !width_ok {
        return Err(format!("DEX static value kind 0x{kind:02x} width {arg} does not fit field type {type_desc}"));
    }
    Ok(())
}

fn encoded_scalar(file: &File<'_>, at: &mut usize, strings: &[DexString], type_desc: &str, depth: usize) -> Result<Encoded, String> {
    if depth > 8 {
        return Err("DEX encoded value nesting exceeds 8".into());
    }
    let header = *file.bytes.get(*at).ok_or("DEX encoded value is truncated")?;
    let kind = header & 0x1f;
    let arg = (header >> 5) as usize;
    static_value_matches(kind, arg, type_desc)?;
    *at += 1;
    if kind == 0x1e {
        return Ok(Encoded::Empty);
    }
    if kind == 0x1f {
        return Ok(Encoded::Value(StaticValue::Boolean(arg != 0)));
    }
    if kind == 0x1c {
        let component = type_desc.get(1..).filter(|text| !text.is_empty()).ok_or("DEX static array type is empty")?;
        let count = file.uleb(at)? as usize;
        if count > 4096 {
            return Err("DEX encoded array exceeds 4096 values".into());
        }
        for _ in 0..count {
            let _ = encoded_scalar(file, at, strings, component, depth + 1)?;
        }
        return Ok(Encoded::Unsupported);
    }
    if matches!(kind, 0x1d | 0x18 | 0x1b | 0x15 | 0x16) {
        *at -= 1;
        skip_encoded(file, at, depth)?;
        return Ok(Encoded::Unsupported);
    }
    let raw = read_bytes(file, at, arg + 1)?;
    Ok(match kind {
        0x00 => Encoded::Value(StaticValue::Byte(sign_extend(raw, arg + 1) as i32)),
        0x02 => Encoded::Value(StaticValue::Short(sign_extend(raw, arg + 1) as i32)),
        0x03 => Encoded::Value(StaticValue::Char(raw as u32)),
        0x04 => Encoded::Value(StaticValue::Int(sign_extend(raw, arg + 1) as i32)),
        0x06 => Encoded::Value(StaticValue::Long(sign_extend(raw, arg + 1))),
        0x10 => Encoded::Value(StaticValue::Float(format_decimal(f64::from(f32::from_bits((raw as u32) << ((3 - arg) * 8)))))),
        0x11 => Encoded::Value(StaticValue::Double(format_decimal(f64::from_bits(raw << ((7 - arg) * 8))))),
        0x17 => {
            let index = raw as usize;
            Encoded::Value(StaticValue::String(strings.get(index).map(|text| text.text.clone()).ok_or("DEX static string index is outside the string table")?))
        }
        _ => Encoded::Unsupported,
    })
}

fn read_encoded(file: &File<'_>, at: &mut usize, depth: usize) -> Result<EncodedValue, String> {
    if depth > 8 {
        return Err("DEX encoded value nesting exceeds 8".into());
    }
    let header = *file.bytes.get(*at).ok_or("DEX encoded value is truncated")?;
    let kind = header & 0x1f;
    let arg = (header >> 5) as usize;
    *at += 1;
    if kind == 0x1e || kind == 0x1f {
        return Ok(EncodedValue::Other);
    }
    if kind == 0x18 {
        return Ok(EncodedValue::Type(read_bytes(file, at, arg + 1)? as usize));
    }
    if kind == 0x1c {
        let count = file.uleb(at)? as usize;
        if count > 4096 {
            return Err("DEX encoded array exceeds 4096 values".into());
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(read_encoded(file, at, depth + 1)?);
        }
        return Ok(EncodedValue::Array(items));
    }
    if kind == 0x1d {
        let _type = file.uleb(at)?;
        let count = file.uleb(at)? as usize;
        if count > 4096 {
            return Err("DEX encoded annotation exceeds 4096 values".into());
        }
        for _ in 0..count {
            let _ = file.uleb(at)?;
            let _ = read_encoded(file, at, depth + 1)?;
        }
        return Ok(EncodedValue::Other);
    }
    let _ = read_bytes(file, at, arg + 1)?;
    Ok(EncodedValue::Other)
}

fn skip_encoded(file: &File<'_>, at: &mut usize, depth: usize) -> Result<(), String> {
    let _ = read_encoded(file, at, depth)?;
    Ok(())
}

fn read_bytes(file: &File<'_>, at: &mut usize, len: usize) -> Result<u64, String> {
    if len > 8 {
        return Err("DEX encoded value is wider than 8 bytes".into());
    }
    let mut raw = 0u64;
    for shift in 0..len {
        let byte = *file.bytes.get(*at).ok_or("DEX encoded value is truncated")?;
        *at += 1;
        raw |= u64::from(byte) << (8 * shift);
    }
    Ok(raw)
}

fn sign_extend(raw: u64, len: usize) -> i64 {
    let bits = len * 8;
    if bits == 0 || bits >= 64 {
        return raw as i64;
    }
    let shift = 64 - bits;
    ((raw << shift) as i64) >> shift
}

fn format_decimal(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() { "-Infinity".into() } else { "Infinity".into() };
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let mut text = format!("{value}");
    text = text.replace('e', "E");
    if let Some(marker) = text.find('E') {
        if !text[..marker].contains('.') {
            text.insert(marker, '0');
            text.insert(marker, '.');
        }
    } else if !text.contains('.') {
        text.push_str(".0");
    }
    text
}

fn model_text_budget(file_len: usize) -> usize {
    file_len.saturating_mul(MODEL_TEXT_FACTOR).max(MODEL_TEXT_FLOOR).min(MODEL_TEXT_CEILING)
}

pub fn image_smali_budget(file_len: usize) -> usize {
    file_len.saturating_mul(IMAGE_SMALI_FACTOR).max(IMAGE_SMALI_FLOOR).min(IMAGE_SMALI_CEILING)
}

fn reference_budget(file_len: usize) -> usize {
    file_len.saturating_mul(48).max(64 * 1024).min(MAX_IMAGE_REFS)
}

fn debug_line_budget(file_len: usize) -> usize {
    file_len.saturating_mul(4).max(16 * 1024).min(MAX_DEBUG_LINES)
}

fn charge(budget: &mut usize, amount: usize) -> bool {
    if amount > *budget {
        false
    } else {
        *budget -= amount;
        true
    }
}

fn keep_text(budget: &mut usize, text: String) -> Result<String, String> {
    if text.len() > *budget {
        return Err("DEX model text exceeds the memory budget".into());
    }
    *budget -= text.len();
    Ok(text)
}

fn descriptor_len(types: &[String], proto: &Proto) -> Result<usize, String> {
    let mut len = 2usize.checked_add(types[proto.ret].len()).ok_or("DEX prototype descriptor length overflows")?;
    for param in &proto.params {
        len = len.checked_add(types[*param].len()).ok_or("DEX prototype descriptor length overflows")?;
    }
    Ok(len)
}

fn render_descriptor(types: &[String], proto: &Proto) -> String {
    let mut text = String::from("(");
    for param in &proto.params {
        text.push_str(&types[*param]);
    }
    text.push(')');
    text.push_str(&types[proto.ret]);
    text
}

fn proto_descriptor(types: &[String], proto: &Proto) -> Result<String, String> {
    let len = descriptor_len(types, proto)?;
    if len > MAX_METHOD_SMALI {
        return Err("DEX prototype descriptor exceeds the method text budget".into());
    }
    Ok(render_descriptor(types, proto))
}

fn take_descriptor(types: &[String], proto: &Proto, budget: &mut usize) -> Result<String, String> {
    let len = descriptor_len(types, proto)?;
    if len > *budget {
        return Err("DEX model text exceeds the memory budget".into());
    }
    *budget -= len;
    let text = render_descriptor(types, proto);
    if text.len() != len {
        return Err("DEX prototype descriptor length changed while it was built".into());
    }
    Ok(text)
}

fn take_signature(name: &str, types: &[String], proto: &Proto, budget: &mut usize) -> Result<String, String> {
    let ret = java_type(&types[proto.ret]);
    let mut params = String::new();
    for (index, param) in proto.params.iter().enumerate() {
        if index != 0 {
            params.push_str(", ");
        }
        let java = java_type(&types[*param]);
        let projected = ret.len()
            .saturating_add(name.len())
            .saturating_add(params.len())
            .saturating_add(java.len())
            .saturating_add(4);
        if projected > *budget {
            return Err("DEX model text exceeds the memory budget".into());
        }
        params.push_str(&java);
    }
    let len = ret.len()
        .checked_add(1)
        .and_then(|n| n.checked_add(name.len()))
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(params.len()))
        .and_then(|n| n.checked_add(1))
        .ok_or("DEX method signature length overflows")?;
    if len > *budget {
        return Err("DEX model text exceeds the memory budget".into());
    }
    *budget -= len;
    Ok(format!("{ret} {name}({params})"))
}

fn type_list(file: &File<'_>, at: usize, types: usize) -> Result<Vec<usize>, String> {
    if at == 0 {
        return Ok(Vec::new());
    }
    if at % 4 != 0 {
        return Err("DEX type list is misaligned".into());
    }
    let count = file.u32(at)? as usize;
    if count > 1024 {
        return Err("DEX type list exceeds 1024 entries".into());
    }
    let list_at = at.checked_add(4).ok_or("DEX type list overflows")?;
    bounds(file, list_at, count.checked_mul(2).ok_or("DEX type list overflows")?)?;
    let mut values = Vec::with_capacity(count);
    for index in 0..count {
        let entry_at = list_at.checked_add(index.checked_mul(2).ok_or("DEX type list overflows")?).ok_or("DEX type list overflows")?;
        values.push(index_of(file.u16(entry_at)? as usize, types, "type list entry")?);
    }
    Ok(values)
}

fn bounds(file: &File<'_>, at: usize, len: usize) -> Result<(), String> {
    if at.checked_add(len).ok_or("DEX range overflows")? > file.bytes.len() {
        return Err(format!("DEX range {at} length {len} is outside the file"));
    }
    Ok(())
}

fn index_of(index: usize, len: usize, what: &str) -> Result<usize, String> {
    if index < len { Ok(index) } else { Err(format!("DEX {what} index {index} is outside 0..{len}")) }
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in bytes {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn sha1(bytes: &[u8]) -> Vec<u8> {
    let mut hash = [
        0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0,
    ];
    let bit_len = (bytes.len() as u64) * 8;
    let mut data = bytes.to_vec();
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut words = [0u32; 80];
        for (index, word) in chunk.chunks(4).take(16).enumerate() {
            words[index] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for index in 16..80 {
            words[index] = (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (hash[0], hash[1], hash[2], hash[3], hash[4]);
        for index in 0..80 {
            let (f, k) = match index {
                0..=19 => ((b & c) | (!b & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(words[index]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        hash[0] = hash[0].wrapping_add(a);
        hash[1] = hash[1].wrapping_add(b);
        hash[2] = hash[2].wrapping_add(c);
        hash[3] = hash[3].wrapping_add(d);
        hash[4] = hash[4].wrapping_add(e);
    }
    hash.iter().flat_map(|word| word.to_be_bytes()).collect()
}

pub fn method_flags(access: u32) -> String {
    let mut names = Vec::new();
    for (bit, name) in [
        (0x1u32, "public"), (0x2, "private"), (0x4, "protected"), (0x8, "static"), (0x10, "final"),
        (0x20, "synchronized"), (0x40, "bridge"), (0x80, "varargs"), (0x100, "native"), (0x400, "abstract"),
        (0x800, "strictfp"), (0x1000, "synthetic"), (0x10000, "constructor"), (0x20000, "declared-synchronized"),
    ] {
        if access & bit != 0 {
            names.push(name);
        }
    }
    names.join(" ")
}

pub fn wrap_method(method: &Method, owner: &str) -> String {
    let _ = owner;
    if !valid_member_name(&method.name, 40) || !valid_method_descriptor(&method.descriptor, 40) {
        return "# DEX method name or descriptor is not a valid identifier\n.end method\n".into();
    }
    let flags = method_flags(method.access);
    let header = if flags.is_empty() {
        format!(".method {}{}\n", method.name, method.descriptor)
    } else {
        format!(".method {flags} {}{}\n", method.name, method.descriptor)
    };
    let mut text = header;
    if method.smali.is_empty() && method.unavailable.is_some() {
        text.push_str(&format!("    # {}\n", method.unavailable.as_deref().unwrap_or("no code")));
    } else {
        text.push_str(&method.smali);
    }
    text.push_str(".end method\n");
    text
}
