//! JVM class-file frontend.
//!
//! The reader walks a real `.class` file: the magic, the version, the whole
//! constant pool with every tag, the access flags, this class, the super
//! class, the interfaces, the fields, the methods and their attributes. The
//! `Code` attribute is read with its exception table, its line number table
//! and its local variable table, and `RuntimeVisibleAnnotations` is read as
//! well.
//!
//! The bytecode is then walked by an abstract interpreter that tracks the
//! operand stack and the local slots, so the graph carries real dataflow: a
//! constant that reaches a local slot reaches the call that uses that slot.
//! String constants that name a URL or a file path become resource nodes with
//! resource-to-code edges to the code that uses them.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::program_graph::*;

const CLASS_MAGIC: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
const ACC_INTERFACE: u16 = 0x0200;

#[derive(Clone, Debug, PartialEq)]
enum RefKind {
    Field,
    Method,
    Interface,
}

#[derive(Clone, Debug)]
enum Cp {
    Empty,
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    Str(u16),
    Ref {
        class: u16,
        name_and_type: u16,
        kind: RefKind,
    },
    NameAndType {
        name: u16,
        descriptor: u16,
    },
    MethodHandle {
        kind: u8,
        reference: u16,
    },
    MethodType(u16),
    Dynamic {
        bootstrap: u16,
        name_and_type: u16,
    },
    InvokeDynamic {
        bootstrap: u16,
        name_and_type: u16,
    },
    Module(u16),
    Package(u16),
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn u1(&mut self) -> Result<u8> {
        let value = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "Class file ended before the field it promised".to_string())?;
        self.pos += 1;
        Ok(value)
    }

    fn u2(&mut self) -> Result<u16> {
        let high = self.u1()? as u16;
        let low = self.u1()? as u16;
        Ok((high << 8) | low)
    }

    fn u4(&mut self) -> Result<u32> {
        let high = self.u2()? as u32;
        let low = self.u2()? as u32;
        Ok((high << 16) | low)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.remaining() < len {
            return Err("Class file ended before the field it promised".into());
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }
}

#[derive(Clone, Debug)]
struct Attribute {
    name: u16,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Member {
    access: u16,
    name: u16,
    descriptor: u16,
    attributes: Vec<Attribute>,
}

#[derive(Clone, Debug)]
struct ExceptionEntry {
    start_pc: u16,
    end_pc: u16,
    handler_pc: u16,
    catch_type: u16,
}

#[derive(Clone, Debug, Default)]
struct CodeInfo {
    max_stack: u16,
    max_locals: u16,
    code: Vec<u8>,
    exceptions: Vec<ExceptionEntry>,
    attributes: Vec<Attribute>,
}

struct ClassFile {
    minor: u16,
    major: u16,
    cp: Vec<Cp>,
    access: u16,
    this_class: u16,
    super_class: u16,
    interfaces: Vec<u16>,
    fields: Vec<Member>,
    methods: Vec<Member>,
    attributes: Vec<Attribute>,
}

fn parse_constant_pool(reader: &mut Reader) -> Result<Vec<Cp>> {
    let count = reader.u2()? as usize;
    let mut pool = vec![Cp::Empty; count.max(1)];
    let mut index = 1usize;
    while index < count {
        let tag = reader.u1()?;
        let entry = match tag {
            1 => {
                let len = reader.u2()? as usize;
                let raw = reader.take(len)?;
                Cp::Utf8(String::from_utf8_lossy(raw).into_owned())
            }
            3 => Cp::Integer(reader.u4()? as i32),
            4 => Cp::Float(f32::from_bits(reader.u4()?)),
            5 => {
                let high = reader.u4()? as u64;
                let low = reader.u4()? as u64;
                Cp::Long(((high << 32) | low) as i64)
            }
            6 => {
                let high = reader.u4()? as u64;
                let low = reader.u4()? as u64;
                Cp::Double(f64::from_bits((high << 32) | low))
            }
            7 => Cp::Class(reader.u2()?),
            8 => Cp::Str(reader.u2()?),
            9 => Cp::Ref {
                class: reader.u2()?,
                name_and_type: reader.u2()?,
                kind: RefKind::Field,
            },
            10 => Cp::Ref {
                class: reader.u2()?,
                name_and_type: reader.u2()?,
                kind: RefKind::Method,
            },
            11 => Cp::Ref {
                class: reader.u2()?,
                name_and_type: reader.u2()?,
                kind: RefKind::Interface,
            },
            12 => Cp::NameAndType {
                name: reader.u2()?,
                descriptor: reader.u2()?,
            },
            15 => Cp::MethodHandle {
                kind: reader.u1()?,
                reference: reader.u2()?,
            },
            16 => Cp::MethodType(reader.u2()?),
            17 => Cp::Dynamic {
                bootstrap: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            18 => Cp::InvokeDynamic {
                bootstrap: reader.u2()?,
                name_and_type: reader.u2()?,
            },
            19 => Cp::Module(reader.u2()?),
            20 => Cp::Package(reader.u2()?),
            other => return Err(format!("Unknown constant pool tag {other}")),
        };
        let wide = matches!(entry, Cp::Long(_) | Cp::Double(_));
        pool[index] = entry;
        index += 1;
        if wide {
            index += 1;
        }
    }
    Ok(pool)
}

fn parse_attributes(reader: &mut Reader) -> Result<Vec<Attribute>> {
    let count = reader.u2()? as usize;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let name = reader.u2()?;
        let len = reader.u4()? as usize;
        if len > 64 * 1024 * 1024 {
            return Err("Class file attribute is longer than the reader accepts".into());
        }
        let data = reader.take(len)?.to_vec();
        out.push(Attribute { name, data });
    }
    Ok(out)
}

fn parse_code(data: &[u8]) -> Result<CodeInfo> {
    let mut reader = Reader::new(data);
    let max_stack = reader.u2()?;
    let max_locals = reader.u2()?;
    let length = reader.u4()? as usize;
    if length > MAX_CODE_BYTES {
        return Err(format!("Method bytecode exceeds the {MAX_CODE_BYTES} byte cap"));
    }
    let code = reader.take(length)?.to_vec();
    let exception_count = reader.u2()? as usize;
    let mut exceptions = Vec::with_capacity(exception_count.min(4096));
    for _ in 0..exception_count {
        exceptions.push(ExceptionEntry {
            start_pc: reader.u2()?,
            end_pc: reader.u2()?,
            handler_pc: reader.u2()?,
            catch_type: reader.u2()?,
        });
    }
    let attributes = parse_attributes(&mut reader)?;
    Ok(CodeInfo {
        max_stack,
        max_locals,
        code,
        exceptions,
        attributes,
    })
}

fn parse_class(bytes: &[u8]) -> Result<ClassFile> {
    if bytes.len() < 10 {
        return Err("Class file is shorter than its header".into());
    }
    if bytes[0..4] != CLASS_MAGIC {
        return Err("Not a class file: the magic number is wrong".into());
    }
    let mut reader = Reader::new(bytes);
    reader.pos = 4;
    let minor = reader.u2()?;
    let major = reader.u2()?;
    let cp = parse_constant_pool(&mut reader)?;
    let access = reader.u2()?;
    let this_class = reader.u2()?;
    let super_class = reader.u2()?;
    let interface_count = reader.u2()? as usize;
    let mut interfaces = Vec::with_capacity(interface_count.min(1024));
    for _ in 0..interface_count {
        interfaces.push(reader.u2()?);
    }
    let field_count = reader.u2()? as usize;
    let mut fields = Vec::with_capacity(field_count.min(4096));
    for _ in 0..field_count {
        fields.push(Member {
            access: reader.u2()?,
            name: reader.u2()?,
            descriptor: reader.u2()?,
            attributes: parse_attributes(&mut reader)?,
        });
    }
    let method_count = reader.u2()? as usize;
    let mut methods = Vec::with_capacity(method_count.min(4096));
    for _ in 0..method_count {
        methods.push(Member {
            access: reader.u2()?,
            name: reader.u2()?,
            descriptor: reader.u2()?,
            attributes: parse_attributes(&mut reader)?,
        });
    }
    let attributes = parse_attributes(&mut reader)?;
    Ok(ClassFile {
        minor,
        major,
        cp,
        access,
        this_class,
        super_class,
        interfaces,
        fields,
        methods,
        attributes,
    })
}

fn utf8(cp: &[Cp], index: u16) -> String {
    match cp.get(index as usize) {
        Some(Cp::Utf8(text)) => text.clone(),
        _ => String::new(),
    }
}

fn class_name(cp: &[Cp], index: u16) -> String {
    match cp.get(index as usize) {
        Some(Cp::Class(name)) => utf8(cp, *name),
        _ => String::new(),
    }
}

fn binary_name(internal: &str) -> String {
    internal.replace('/', ".")
}

fn name_and_type(cp: &[Cp], index: u16) -> (String, String) {
    match cp.get(index as usize) {
        Some(Cp::NameAndType { name, descriptor }) => (utf8(cp, *name), utf8(cp, *descriptor)),
        _ => (String::new(), String::new()),
    }
}

/// The owner, name, descriptor and kind of a field or method reference.
fn ref_target(cp: &[Cp], index: u16) -> (String, String, String, RefKind) {
    match cp.get(index as usize) {
        Some(Cp::Ref {
            class,
            name_and_type: entry,
            kind,
        }) => {
            let (name, descriptor) = name_and_type(cp, *entry);
            (class_name(cp, *class), name, descriptor, kind.clone())
        }
        _ => (String::new(), String::new(), String::new(), RefKind::Method),
    }
}

/// Split a method descriptor into its parameter types and its return type.
fn parse_descriptor(descriptor: &str) -> (Vec<String>, String) {
    let mut params = Vec::new();
    let mut return_type = String::new();
    let chars: Vec<char> = descriptor.chars().collect();
    let mut i = 0usize;
    if chars.first() == Some(&'(') {
        i = 1;
        while i < chars.len() && chars[i] != ')' {
            let start = i;
            while i < chars.len() && chars[i] == '[' {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            if chars[i] == 'L' {
                while i < chars.len() && chars[i] != ';' {
                    i += 1;
                }
                i += 1;
            } else {
                i += 1;
            }
            params.push(chars[start..i.min(chars.len())].iter().collect());
        }
        i += 1;
    }
    if i < chars.len() {
        let start = i;
        while i < chars.len() && chars[i] == '[' {
            i += 1;
        }
        if i < chars.len() {
            if chars[i] == 'L' {
                while i < chars.len() && chars[i] != ';' {
                    i += 1;
                }
                i += 1;
            } else {
                i += 1;
            }
        }
        return_type = chars[start..i.min(chars.len())].iter().collect();
    }
    (params, return_type)
}

/// Whether a string names a URL or a file path.
pub fn classify_resource(text: &str) -> Option<&'static str> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for scheme in [
        "http://",
        "https://",
        "file://",
        "ftp://",
        "ws://",
        "wss://",
        "data:",
        "content://",
        "android.resource://",
        "jar:",
        "classpath:",
    ] {
        if lower.starts_with(scheme) {
            return Some("url");
        }
    }
    if lower.contains("://") {
        return Some("url");
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
    {
        return Some("path");
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'/' || bytes[2] == b'\\') {
        return Some("path");
    }
    if let Some(dot) = trimmed.rfind('.') {
        let ext = trimmed[dot + 1..].to_ascii_lowercase();
        if !ext.is_empty() && ext.len() <= 6 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            const EXTENSIONS: &[&str] = &[
                "json", "xml", "txt", "html", "htm", "css", "js", "png", "jpg", "jpeg", "gif",
                "webp", "svg", "so", "dex", "apk", "jar", "aar", "db", "sqlite", "properties",
                "yml", "yaml", "csv", "pdf", "zip", "md", "kt", "java", "conf", "log", "bin",
            ];
            if EXTENSIONS.contains(&ext.as_str()) {
                return Some("path");
            }
        }
    }
    None
}

fn access_names(flags: u16) -> Vec<Json> {
    let table: [(u16, &str); 12] = [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0020, "synchronized"),
        (0x0040, "volatile"),
        (0x0080, "transient"),
        (0x0100, "native"),
        (0x0400, "abstract"),
        (0x1000, "synthetic"),
        (0x2000, "annotation"),
    ];
    table
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| s(name))
        .collect()
}

fn stem(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base = base.strip_suffix(".class").unwrap_or(base);
    let mut out = String::new();
    for c in base.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("class");
    }
    out
}

/// The abstract value of one stack slot or local slot.
#[derive(Clone, Debug, PartialEq)]
enum VType {
    Int,
    Long,
    Float,
    Double,
    Ref(String),
    Null,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
struct Slot {
    node: Option<String>,
    ty: VType,
}

impl Slot {
    fn of(ty: VType) -> Slot {
        Slot { node: None, ty }
    }
}

/// Opcode names used for statements and call sites.
fn opcode_name(op: u8) -> &'static str {
    match op {
        0x00 => "nop",
        0x01 => "aconst_null",
        0x02..=0x08 => "iconst",
        0x09 | 0x0a => "lconst",
        0x0b..=0x0d => "fconst",
        0x0e | 0x0f => "dconst",
        0x10 => "bipush",
        0x11 => "sipush",
        0x12 => "ldc",
        0x13 => "ldc_w",
        0x14 => "ldc2_w",
        0x15 => "iload",
        0x16 => "lload",
        0x17 => "fload",
        0x18 => "dload",
        0x19 => "aload",
        0x1a..=0x1d => "iload_n",
        0x1e..=0x21 => "lload_n",
        0x22..=0x25 => "fload_n",
        0x26..=0x29 => "dload_n",
        0x2a..=0x2d => "aload_n",
        0x2e..=0x35 => "array_load",
        0x36 => "istore",
        0x37 => "lstore",
        0x38 => "fstore",
        0x39 => "dstore",
        0x3a => "astore",
        0x3b..=0x3e => "istore_n",
        0x3f..=0x42 => "lstore_n",
        0x43..=0x46 => "fstore_n",
        0x47..=0x4a => "dstore_n",
        0x4b..=0x4e => "astore_n",
        0x4f..=0x56 => "array_store",
        0x57 => "pop",
        0x58 => "pop2",
        0x59 => "dup",
        0x5a => "dup_x1",
        0x5b => "dup_x2",
        0x5c => "dup2",
        0x5d => "dup2_x1",
        0x5e => "dup2_x2",
        0x5f => "swap",
        0x60..=0x73 => "arithmetic",
        0x74..=0x77 => "negate",
        0x78..=0x83 => "shift_or_bitwise",
        0x84 => "iinc",
        0x85..=0x93 => "convert",
        0x94..=0x98 => "compare",
        0x99..=0x9e => "branch_if",
        0x9f..=0xa4 => "branch_if_compare",
        0xa5 | 0xa6 => "branch_if_reference",
        0xa7 => "goto",
        0xa8 => "jsr",
        0xa9 => "ret",
        0xaa => "tableswitch",
        0xab => "lookupswitch",
        0xac..=0xb0 => "return",
        0xb1 => "return_void",
        0xb2 => "getstatic",
        0xb3 => "putstatic",
        0xb4 => "getfield",
        0xb5 => "putfield",
        0xb6 => "invokevirtual",
        0xb7 => "invokespecial",
        0xb8 => "invokestatic",
        0xb9 => "invokeinterface",
        0xba => "invokedynamic",
        0xbb => "new",
        0xbc => "newarray",
        0xbd => "anewarray",
        0xbe => "arraylength",
        0xbf => "athrow",
        0xc0 => "checkcast",
        0xc1 => "instanceof",
        0xc2 => "monitorenter",
        0xc3 => "monitorexit",
        0xc4 => "wide",
        0xc5 => "multianewarray",
        0xc6 => "ifnull",
        0xc7 => "ifnonnull",
        0xc8 => "goto_w",
        0xc9 => "jsr_w",
        _ => "unknown",
    }
}

/// Length of the instruction at one offset.
fn instruction_length(code: &[u8], pc: usize) -> usize {
    let op = match code.get(pc) {
        Some(value) => *value,
        None => return 1,
    };
    match op {
        0xc4 => {
            let next = code.get(pc + 1).copied().unwrap_or(0);
            if next == 0x84 {
                6
            } else {
                4
            }
        }
        0xaa => {
            let mut base = pc + 1;
            while base % 4 != 0 {
                base += 1;
            }
            let low = read_i32(code, base + 4).unwrap_or(0);
            let high = read_i32(code, base + 8).unwrap_or(0);
            let count = (high as i64 - low as i64 + 1).max(0) as usize;
            base + 12 + count * 4 - pc
        }
        0xab => {
            let mut base = pc + 1;
            while base % 4 != 0 {
                base += 1;
            }
            let pairs = read_i32(code, base + 4).unwrap_or(0).max(0) as usize;
            base + 8 + pairs * 8 - pc
        }
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc | 0xbd => 2,
        0x11 | 0x13 | 0x14 | 0x84 | 0xb2..=0xb8 | 0xc0 | 0xc1 => 3,
        0xc5 => 4,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0x99..=0xa8 | 0xc6 | 0xc7 => 3,
        _ => 1,
    }
}

fn read_i32(code: &[u8], at: usize) -> Option<i32> {
    if at + 4 > code.len() {
        return None;
    }
    Some(i32::from_be_bytes([
        code[at],
        code[at + 1],
        code[at + 2],
        code[at + 3],
    ]))
}

fn read_u16(code: &[u8], at: usize) -> Option<u16> {
    if at + 2 > code.len() {
        return None;
    }
    Some(u16::from_be_bytes([code[at], code[at + 1]]))
}

fn read_i16(code: &[u8], at: usize) -> Option<i16> {
    read_u16(code, at).map(|value| value as i16)
}

/// Branch targets of one instruction, when it has any.
fn branch_targets(code: &[u8], pc: usize) -> Vec<usize> {
    let op = match code.get(pc) {
        Some(value) => *value,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    match op {
        0x99..=0xa8 | 0xc6 | 0xc7 => {
            if let Some(offset) = read_i16(code, pc + 1) {
                out.push((pc as i32 + offset as i32).max(0) as usize);
            }
        }
        0xc8 | 0xc9 => {
            if let Some(offset) = read_i32(code, pc + 1) {
                out.push((pc as i64 + offset as i64).max(0) as usize);
            }
        }
        0xaa => {
            let mut base = pc + 1;
            while base % 4 != 0 {
                base += 1;
            }
            if let Some(offset) = read_i32(code, base) {
                out.push((pc as i64 + offset as i64).max(0) as usize);
            }
            let low = read_i32(code, base + 4).unwrap_or(0);
            let high = read_i32(code, base + 8).unwrap_or(0);
            let count = (high as i64 - low as i64 + 1).max(0) as usize;
            for step in 0..count {
                if let Some(offset) = read_i32(code, base + 12 + step * 4) {
                    out.push((pc as i64 + offset as i64).max(0) as usize);
                }
            }
        }
        0xab => {
            let mut base = pc + 1;
            while base % 4 != 0 {
                base += 1;
            }
            if let Some(offset) = read_i32(code, base) {
                out.push((pc as i64 + offset as i64).max(0) as usize);
            }
            let pairs = read_i32(code, base + 4).unwrap_or(0).max(0) as usize;
            for step in 0..pairs {
                if let Some(offset) = read_i32(code, base + 8 + step * 8) {
                    out.push((pc as i64 + offset as i64).max(0) as usize);
                }
            }
        }
        _ => {}
    }
    out.retain(|target| *target < code.len());
    out
}

/// Whether an instruction ends a basic block.
fn ends_block(op: u8) -> bool {
    matches!(op, 0xa7 | 0xc8 | 0xa9 | 0xaa | 0xab | 0xac..=0xb1 | 0xbf)
}

fn read_line_numbers(data: &[u8]) -> Vec<(u16, u16)> {
    let mut reader = Reader::new(data);
    let mut out = Vec::new();
    let count = match reader.u2() {
        Ok(value) => value as usize,
        Err(_) => return out,
    };
    for _ in 0..count.min(65535) {
        match (reader.u2(), reader.u2()) {
            (Ok(start), Ok(line)) => out.push((start, line)),
            _ => break,
        }
    }
    out
}

fn read_local_variables(data: &[u8]) -> Vec<(u16, u16, u16, u16, u16)> {
    let mut reader = Reader::new(data);
    let mut out = Vec::new();
    let count = match reader.u2() {
        Ok(value) => value as usize,
        Err(_) => return out,
    };
    for _ in 0..count.min(65535) {
        match (
            reader.u2(),
            reader.u2(),
            reader.u2(),
            reader.u2(),
            reader.u2(),
        ) {
            (Ok(start), Ok(length), Ok(name), Ok(descriptor), Ok(index)) => {
                out.push((start, length, name, descriptor, index))
            }
            _ => break,
        }
    }
    out
}

fn constant_text(cp: &[Cp], index: u16) -> String {
    match cp.get(index as usize) {
        Some(Cp::Utf8(text)) => text.clone(),
        Some(Cp::Integer(value)) => value.to_string(),
        Some(Cp::Float(value)) => value.to_string(),
        Some(Cp::Long(value)) => value.to_string(),
        Some(Cp::Double(value)) => value.to_string(),
        Some(Cp::Str(target)) => utf8(cp, *target),
        _ => String::new(),
    }
}

fn read_element_value(reader: &mut Reader, cp: &[Cp]) -> Result<(String, String)> {
    let tag = reader.u1()?;
    let value = match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' => {
            let index = reader.u2()?;
            (
                String::from_utf8_lossy(&[tag]).into_owned(),
                constant_text(cp, index),
            )
        }
        b'e' => {
            let type_index = reader.u2()?;
            let name_index = reader.u2()?;
            (
                "enum".to_string(),
                format!("{}.{}", utf8(cp, type_index), utf8(cp, name_index)),
            )
        }
        b'c' => {
            let index = reader.u2()?;
            ("class".to_string(), class_name(cp, index))
        }
        b'@' => {
            let annotation = read_annotation(reader, cp)?;
            ("annotation".to_string(), annotation.0)
        }
        b'[' => {
            let count = reader.u2()?;
            let mut parts = Vec::new();
            for _ in 0..count.min(1024) {
                let (kind, text) = read_element_value(reader, cp)?;
                parts.push(format!("{kind}={text}"));
            }
            ("array".to_string(), parts.join(", "))
        }
        other => return Err(format!("Unknown annotation element tag {}", other as char)),
    };
    Ok(value)
}

fn read_annotation(
    reader: &mut Reader,
    cp: &[Cp],
) -> Result<(String, Vec<(String, String, String)>)> {
    let type_index = reader.u2()?;
    let descriptor = utf8(cp, type_index);
    let count = reader.u2()? as usize;
    let mut elements = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let name_index = reader.u2()?;
        let (kind, text) = read_element_value(reader, cp)?;
        elements.push((utf8(cp, name_index), kind, text));
    }
    Ok((descriptor, elements))
}

fn read_annotations(data: &[u8], cp: &[Cp]) -> Vec<(String, Vec<(String, String, String)>)> {
    let mut reader = Reader::new(data);
    let mut out = Vec::new();
    let count = match reader.u2() {
        Ok(value) => value as usize,
        Err(_) => return out,
    };
    for _ in 0..count.min(1024) {
        match read_annotation(&mut reader, cp) {
            Ok(annotation) => out.push(annotation),
            Err(_) => break,
        }
    }
    out
}

/// One method as it appears in the graph.
#[derive(Clone)]
struct MethodEntry {
    name: String,
    descriptor: String,
    id: String,
}

/// Abstract interpreter over the bytecode of one method.
struct Interp<'a> {
    builder: &'a mut Builder,
    cp: &'a [Cp],
    this_name: String,
    method_id: String,
    method_label: String,
    lines: Vec<(u16, u16)>,
    locals: Vec<(u16, u16, u16, String, String)>,
    slots: Vec<Slot>,
    stack: Vec<Slot>,
    block_of: Vec<usize>,
    targets: Vec<usize>,
    methods: Vec<MethodEntry>,
    fields: Vec<(String, String, String, String)>,
}

impl<'a> Interp<'a> {
    fn line_at(&self, pc: usize) -> u64 {
        let mut line = 0u64;
        for (start, value) in &self.lines {
            if (*start as usize) <= pc {
                line = *value as u64;
            } else {
                break;
            }
        }
        line
    }

    fn local_node(&self, index: usize, pc: usize) -> Option<String> {
        for (start, length, slot, _name, id) in &self.locals {
            if *slot as usize == index
                && (pc as u16) >= *start
                && (pc as u16) < start.saturating_add(*length)
            {
                return Some(id.clone());
            }
        }
        None
    }

    fn push(&mut self, slot: Slot) {
        self.stack.push(slot);
    }

    fn pop(&mut self) -> Slot {
        self.stack.pop().unwrap_or_else(|| Slot::of(VType::Unknown))
    }

    fn pop_many(&mut self, count: usize) -> Vec<Slot> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.pop());
        }
        out.reverse();
        out
    }

    fn statement(&mut self, pc: usize, opcode: &str) -> Option<String> {
        let id = self.builder.node(
            NodeKind::Statement,
            &format!("{opcode} at {pc}"),
            vec![
                ("offset", n(pc)),
                ("opcode", s(opcode)),
                ("line", n(self.line_at(pc))),
                ("method", s(&self.method_label)),
            ],
        )?;
        self.builder.edge(
            &self.method_id,
            &id,
            EdgeKind::Contains,
            vec![("role", s("statement"))],
        );
        Some(id)
    }

    /// The node of a field, created on first use when it is not in this class.
    fn field_node(&mut self, owner: &str, name: &str, descriptor: &str) -> Option<String> {
        let owner_key = owner.replace('/', ".");
        if let Some((_, _, _, id)) = self.fields.iter().find(|entry| {
            entry.0.replace('/', ".") == owner_key
                && entry.1 == name
                && entry.2 == descriptor
        }) {
            return Some(id.clone());
        }
        let key = (owner.to_string(), name.to_string(), descriptor.to_string());
        let external = owner != self.this_name;
        let id = self.builder.node(
            NodeKind::Field,
            &format!("{owner}.{name}:{descriptor}"),
            vec![
                ("name", s(name)),
                ("descriptor", s(descriptor)),
                ("owner", s(owner)),
                ("external", Bool(external)),
            ],
        )?;
        self.fields.push((key.0, key.1, key.2, id.clone()));
        Some(id)
    }

    /// Record that a value reaches a place, and that the place reads it.
    fn flow_into(&mut self, origin: Option<&String>, target: &str, reader: Option<&str>) {
        let reader = reader.map(|text| text.to_string());
        if let Some(origin) = origin {
            if origin != target {
                self.builder
                    .edge(origin, target, EdgeKind::FlowsTo, vec![("role", s("value"))]);
            }
        }
        if let Some(origin) = origin {
            let is_local = self
                .builder
                .graph_node(origin)
                .map(|node| node.kind == NodeKind::Local)
                .unwrap_or(false);
            if is_local {
                if let Some(reader) = reader.as_ref() {
                    self.builder
                        .edge(origin, reader, EdgeKind::Reads, vec![("role", s("read"))]);
                }
            }
        }
    }

    /// A constant from the pool. A string that names a URL or a path becomes
    /// a resource node instead of a plain constant.
    fn constant_node(&mut self, index: u16) -> Option<Slot> {
        let (kind, value, ty) = match self.cp.get(index as usize) {
            Some(Cp::Str(target)) => {
                let text = utf8(self.cp, *target);
                match classify_resource(&text) {
                    Some(resource_kind) => {
                        let id = self.builder.node(
                            NodeKind::Resource,
                            &text,
                            vec![
                                ("value", s(&text)),
                                ("resource_kind", s(resource_kind)),
                                ("constant_kind", s("string")),
                            ],
                        )?;
                        return Some(Slot {
                            node: Some(id),
                            ty: VType::Ref("java/lang/String".into()),
                        });
                    }
                    None => ("string", text, VType::Ref("java/lang/String".into())),
                }
            }
            Some(Cp::Integer(value)) => ("integer", value.to_string(), VType::Int),
            Some(Cp::Float(value)) => ("float", value.to_string(), VType::Float),
            Some(Cp::Long(value)) => ("long", value.to_string(), VType::Long),
            Some(Cp::Double(value)) => ("double", value.to_string(), VType::Double),
            Some(Cp::Class(target)) => (
                "class",
                class_name(self.cp, *target),
                VType::Ref(class_name(self.cp, *target)),
            ),
            _ => return None,
        };
        let id = self.builder.node(
            NodeKind::Constant,
            &value,
            vec![("value", s(&value)), ("constant_kind", s(kind))],
        )?;
        Some(Slot {
            node: Some(id),
            ty,
        })
    }

    fn store(&mut self, index: usize, value: Slot, pc: usize, opcode: &str) {
        let local_id = self.local_node(index, pc);
        let statement = self.statement(pc, opcode);
        if let Some(local_id) = local_id.as_ref() {
            if let Some(statement) = statement.as_ref() {
                self.builder
                    .edge(statement, local_id, EdgeKind::Writes, vec![("role", s("write"))]);
            }
            self.flow_into(value.node.as_ref(), local_id, statement.as_deref());
        } else if let Some(statement) = statement.as_ref() {
            self.flow_into(value.node.as_ref(), statement, Some(statement.as_str()));
        }
        let carried = local_id.or(value.node);
        self.slots[index] = Slot {
            node: carried,
            ty: value.ty,
        };
    }

    fn invoke(&mut self, code: &[u8], pc: usize, op: u8) {
        let index = read_u16(code, pc + 1).unwrap_or(0);
        let (owner, name, descriptor, kind) = ref_target(self.cp, index);
        let (params, _return_type) = parse_descriptor(&descriptor);
        let argument_count = params.len();
        let static_call = op == 0xb8;
        let arguments = self.pop_many(argument_count);
        if !static_call {
            self.pop();
        }
        let statement = self.statement(pc, opcode_name(op));
        let call_site = self.builder.node(
            NodeKind::CallSite,
            &format!("{owner}.{name}{descriptor}"),
            vec![
                ("opcode", s(opcode_name(op))),
                ("offset", n(pc)),
                ("line", n(self.line_at(pc))),
                ("name", s(&name)),
                ("owner", s(&owner)),
                ("descriptor", s(&descriptor)),
                ("argument_count", n(argument_count)),
                ("method", s(&self.method_label)),
            ],
        );
        let Some(call_site) = call_site else {
            self.push(Slot::of(VType::Unknown));
            return;
        };
        if let Some(statement) = statement.as_ref() {
            self.builder.edge(
                statement,
                &call_site,
                EdgeKind::Contains,
                vec![("role", s("call"))],
            );
        }
        let resolved = self
            .methods
            .iter()
            .find(|entry| entry.name == name && entry.descriptor == descriptor && owner == self.this_name)
            .map(|entry| entry.id.clone());
        let call = self.builder.node(
            NodeKind::Call,
            &format!("{owner}.{name}{descriptor}"),
            vec![
                ("name", s(&name)),
                ("owner", s(&owner)),
                ("descriptor", s(&descriptor)),
                (
                    "reference_kind",
                    s(match kind {
                        RefKind::Field => "field",
                        RefKind::Method => "method",
                        RefKind::Interface => "interface",
                    }),
                ),
                (
                    "resolution",
                    s(if resolved.is_some() {
                        "same_class"
                    } else {
                        "external"
                    }),
                ),
            ],
        );
        if let Some(call) = call {
            self.builder
                .edge(&call_site, &call, EdgeKind::Calls, vec![("role", s("callee"))]);
            if let Some(target) = resolved {
                self.builder.edge(
                    &call,
                    &target,
                    EdgeKind::ResolvesTo,
                    vec![("resolution", s("same_class"))],
                );
            }
        }
        for (index, argument) in arguments.iter().enumerate() {
            let _ = index;
            self.flow_into(argument.node.as_ref(), &call_site, Some(&call_site));
        }
        self.push(Slot {
            node: Some(call_site),
            ty: VType::Ref(owner),
        });
    }

    fn new_object(&mut self, code: &[u8], pc: usize) {
        let index = read_u16(code, pc + 1).unwrap_or(0);
        let owner = class_name(self.cp, index);
        let statement = self.statement(pc, "new");
        let call_site = self.builder.node(
            NodeKind::CallSite,
            &format!("new {owner}"),
            vec![
                ("opcode", s("new")),
                ("offset", n(pc)),
                ("line", n(self.line_at(pc))),
                ("name", s("<init>")),
                ("owner", s(&owner)),
                ("descriptor", s("()V")),
                ("argument_count", n(0)),
                ("method", s(&self.method_label)),
            ],
        );
        let Some(call_site) = call_site else {
            self.push(Slot::of(VType::Ref(owner)));
            return;
        };
        if let Some(statement) = statement.as_ref() {
            self.builder.edge(
                statement,
                &call_site,
                EdgeKind::Contains,
                vec![("role", s("call"))],
            );
        }
        let resolved = self
            .methods
            .iter()
            .find(|entry| entry.name == "<init>" && owner == self.this_name)
            .map(|entry| entry.id.clone());
        let call = self.builder.node(
            NodeKind::Call,
            &format!("{owner}.<init>()V"),
            vec![
                ("name", s("<init>")),
                ("owner", s(&owner)),
                ("descriptor", s("()V")),
                ("reference_kind", s("method")),
                (
                    "resolution",
                    s(if resolved.is_some() {
                        "same_class"
                    } else {
                        "external"
                    }),
                ),
            ],
        );
        if let Some(call) = call {
            self.builder
                .edge(&call_site, &call, EdgeKind::Calls, vec![("role", s("callee"))]);
            if let Some(target) = resolved {
                self.builder.edge(
                    &call,
                    &target,
                    EdgeKind::ResolvesTo,
                    vec![("resolution", s("same_class"))],
                );
            }
        }
        self.push(Slot {
            node: Some(call_site),
            ty: VType::Ref(owner),
        });
    }

    fn run(&mut self, code: &[u8]) {
        let mut pc = 0usize;
        while pc < code.len() {
            let op = code[pc];
            let length = instruction_length(code, pc);
            if self.targets.contains(&pc) {
                self.stack.clear();
            }
            self.step(code, pc, op);
            pc += length;
        }
    }

    fn step(&mut self, code: &[u8], pc: usize, op: u8) {
        let operand = read_u16(code, pc + 1).unwrap_or(0);
        match op {
            0x01 => self.push(Slot::of(VType::Null)),
            0x02..=0x08 => self.push(Slot::of(VType::Int)),
            0x09 | 0x0a => self.push(Slot::of(VType::Long)),
            0x0b..=0x0d => self.push(Slot::of(VType::Float)),
            0x0e | 0x0f => self.push(Slot::of(VType::Double)),
            0x10 | 0x11 => self.push(Slot::of(VType::Int)),
            0x12 | 0x13 => {
                let index = if op == 0x12 {
                    code.get(pc + 1).copied().unwrap_or(0) as u16
                } else {
                    operand
                };
                match self.constant_node(index) {
                    Some(slot) => self.push(slot),
                    None => self.push(Slot::of(VType::Unknown)),
                }
            }
            0x14 => match self.constant_node(operand) {
                Some(slot) => self.push(slot),
                None => self.push(Slot::of(VType::Long)),
            },
            0x15..=0x19 => {
                let index = operand as usize;
                let slot = self
                    .slots
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| Slot::of(VType::Unknown));
                let carried = slot.node.clone().or_else(|| self.local_node(index, pc));
                self.push(Slot {
                    node: carried,
                    ty: slot.ty,
                });
            }
            0x1a..=0x2d => {
                let index = (op - 0x1a) as usize % 4;
                let slot = self
                    .slots
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| Slot::of(VType::Unknown));
                let carried = slot.node.clone().or_else(|| self.local_node(index, pc));
                self.push(Slot {
                    node: carried,
                    ty: slot.ty,
                });
            }
            0x2e..=0x35 => {
                self.pop();
                self.pop();
                self.push(Slot::of(VType::Unknown));
            }
            0x36..=0x3a => {
                let index = operand as usize;
                let value = self.pop();
                self.store(index, value, pc, opcode_name(op));
            }
            0x3b..=0x4e => {
                let index = (op - 0x3b) as usize % 4;
                let value = self.pop();
                self.store(index, value, pc, opcode_name(op));
            }
            0x4f..=0x56 => {
                let value = self.pop();
                self.pop();
                self.pop();
                let statement = self.statement(pc, opcode_name(op));
                if let Some(statement) = statement.as_ref() {
                    self.flow_into(value.node.as_ref(), statement, Some(statement.as_str()));
                }
            }
            0x57 => {
                self.pop();
            }
            0x58 => {
                self.pop();
                self.pop();
            }
            0x59 => {
                let top = self.stack.last().cloned();
                if let Some(top) = top {
                    self.push(top);
                }
            }
            0x5a => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.clone());
                self.push(b);
                self.push(a);
            }
            0x5b => {
                let a = self.pop();
                let b = self.pop();
                let c = self.pop();
                self.push(a.clone());
                self.push(c);
                self.push(b);
                self.push(a);
            }
            0x5c => {
                let top = self.stack.last().cloned();
                if let Some(top) = top {
                    self.push(top);
                }
            }
            0x5d | 0x5e => {
                let a = self.pop();
                let b = self.pop();
                self.push(a);
                self.push(b);
            }
            0x5f => {
                let a = self.pop();
                let b = self.pop();
                self.push(a);
                self.push(b);
            }
            0x60..=0x73 => {
                self.pop();
                self.pop();
                let ty = match op % 4 {
                    1 => VType::Long,
                    2 => VType::Float,
                    3 => VType::Double,
                    _ => VType::Int,
                };
                self.push(Slot::of(ty));
            }
            0x74..=0x77 => {
                self.pop();
                let ty = match op % 4 {
                    1 => VType::Long,
                    2 => VType::Float,
                    3 => VType::Double,
                    _ => VType::Int,
                };
                self.push(Slot::of(ty));
            }
            0x78..=0x83 => {
                self.pop();
                self.pop();
                self.push(Slot::of(VType::Int));
            }
            0x84 => {
                let index = operand as usize;
                let statement = self.statement(pc, "iinc");
                if let Some(local_id) = self.local_node(index, pc) {
                    if let Some(statement) = statement.as_ref() {
                        self.builder
                            .edge(statement, &local_id, EdgeKind::Writes, vec![("role", s("write"))]);
                    }
                }
            }
            0x85..=0x93 => {
                self.pop();
                self.push(Slot::of(VType::Int));
            }
            0x94..=0x98 => {
                self.pop();
                self.pop();
                self.push(Slot::of(VType::Int));
            }
            0x99..=0x9e | 0xc6 | 0xc7 => {
                self.pop();
                self.statement(pc, opcode_name(op));
            }
            0x9f..=0xa4 | 0xa5 | 0xa6 => {
                self.pop();
                self.pop();
                self.statement(pc, opcode_name(op));
            }
            0xa7 | 0xa8 | 0xc8 | 0xc9 => {
                self.statement(pc, opcode_name(op));
            }
            0xa9 => {
                self.statement(pc, "ret");
            }
            0xaa | 0xab => {
                self.pop();
                self.statement(pc, opcode_name(op));
            }
            0xac..=0xb0 => {
                let value = self.pop();
                let statement = self.statement(pc, opcode_name(op));
                if let Some(statement) = statement.as_ref() {
                    self.flow_into(value.node.as_ref(), statement, Some(statement.as_str()));
                }
            }
            0xb1 => {
                self.statement(pc, "return_void");
            }
            0xb2 => {
                let (owner, name, descriptor, _) = ref_target(self.cp, operand);
                let statement = self.statement(pc, "getstatic");
                let field = self.field_node(&owner, &name, &descriptor);
                if let (Some(field), Some(statement)) = (field.as_ref(), statement.as_ref()) {
                    self.builder
                        .edge(field, statement, EdgeKind::Reads, vec![("role", s("read"))]);
                }
                self.push(Slot {
                    node: field,
                    ty: VType::Ref(owner),
                });
            }
            0xb3 => {
                let value = self.pop();
                let (owner, name, descriptor, _) = ref_target(self.cp, operand);
                let statement = self.statement(pc, "putstatic");
                let field = self.field_node(&owner, &name, &descriptor);
                if let Some(field) = field.as_ref() {
                    if let Some(statement) = statement.as_ref() {
                        self.builder
                            .edge(statement, field, EdgeKind::Writes, vec![("role", s("write"))]);
                    }
                    self.flow_into(value.node.as_ref(), field, statement.as_deref());
                }
            }
            0xb4 => {
                self.pop();
                let (owner, name, descriptor, _) = ref_target(self.cp, operand);
                let statement = self.statement(pc, "getfield");
                let field = self.field_node(&owner, &name, &descriptor);
                if let (Some(field), Some(statement)) = (field.as_ref(), statement.as_ref()) {
                    self.builder
                        .edge(field, statement, EdgeKind::Reads, vec![("role", s("read"))]);
                }
                self.push(Slot {
                    node: field,
                    ty: VType::Ref(owner),
                });
            }
            0xb5 => {
                let value = self.pop();
                self.pop();
                let (owner, name, descriptor, _) = ref_target(self.cp, operand);
                let statement = self.statement(pc, "putfield");
                let field = self.field_node(&owner, &name, &descriptor);
                if let Some(field) = field.as_ref() {
                    if let Some(statement) = statement.as_ref() {
                        self.builder
                            .edge(statement, field, EdgeKind::Writes, vec![("role", s("write"))]);
                    }
                    self.flow_into(value.node.as_ref(), field, statement.as_deref());
                }
            }
            0xb6..=0xb9 => self.invoke(code, pc, op),
            0xba => {
                let (name, descriptor) = name_and_type(self.cp, operand);
                let statement = self.statement(pc, "invokedynamic");
                let call_site = self.builder.node(
                    NodeKind::CallSite,
                    &format!("{name}{descriptor}"),
                    vec![
                        ("opcode", s("invokedynamic")),
                        ("offset", n(pc)),
                        ("line", n(self.line_at(pc))),
                        ("name", s(&name)),
                        ("owner", s("dynamic")),
                        ("descriptor", s(&descriptor)),
                        ("method", s(&self.method_label)),
                    ],
                );
                if let Some(call_site) = call_site {
                    if let Some(statement) = statement.as_ref() {
                        self.builder.edge(
                            statement,
                            &call_site,
                            EdgeKind::Contains,
                            vec![("role", s("call"))],
                        );
                    }
                    let call = self.builder.node(
                        NodeKind::Call,
                        &format!("{name}{descriptor}"),
                        vec![
                            ("name", s(&name)),
                            ("owner", s("dynamic")),
                            ("descriptor", s(&descriptor)),
                            ("reference_kind", s("dynamic")),
                            ("resolution", s("bootstrap")),
                        ],
                    );
                    if let Some(call) = call {
                        self.builder
                            .edge(&call_site, &call, EdgeKind::Calls, vec![("role", s("callee"))]);
                    }
                    self.push(Slot {
                        node: Some(call_site),
                        ty: VType::Unknown,
                    });
                }
            }
            0xbb => self.new_object(code, pc),
            0xbc | 0xbd => {
                self.pop();
                self.push(Slot::of(VType::Ref("[".into())));
            }
            0xbe => {
                self.pop();
                self.push(Slot::of(VType::Int));
            }
            0xbf => {
                let value = self.pop();
                let statement = self.statement(pc, "athrow");
                if let Some(statement) = statement.as_ref() {
                    self.flow_into(value.node.as_ref(), statement, Some(statement.as_str()));
                }
            }
            0xc0 => {
                let slot = self.pop();
                let target = class_name(self.cp, operand);
                self.push(Slot {
                    node: slot.node,
                    ty: VType::Ref(target),
                });
            }
            0xc1 => {
                self.pop();
                self.push(Slot::of(VType::Int));
            }
            0xc2 | 0xc3 => {
                self.pop();
                self.statement(pc, opcode_name(op));
            }
            0xc4 => {
                let inner = code.get(pc + 1).copied().unwrap_or(0);
                let length = instruction_length(code, pc);
                if inner == 0x84 {
                    let index = read_u16(code, pc + 2).unwrap_or(0) as usize;
                    let statement = self.statement(pc, "wide_iinc");
                    if let Some(local_id) = self.local_node(index, pc) {
                        if let Some(statement) = statement.as_ref() {
                            self.builder.edge(
                                statement,
                                &local_id,
                                EdgeKind::Writes,
                                vec![("role", s("write"))],
                            );
                        }
                    }
                } else {
                    self.statement(pc, opcode_name(inner));
                }
                let _ = length;
            }
            0xc5 => {
                let count = code.get(pc + 3).copied().unwrap_or(1) as usize;
                for _ in 0..count {
                    self.pop();
                }
                self.push(Slot::of(VType::Ref("[".into())));
            }
            _ => {}
        }
    }
}

/// Build a program graph from one class file.
pub fn build(bytes: &[u8], name: &str, args: &Json) -> Result<Graph> {
    if bytes.len() > MAX_CLASS_BYTES {
        return Err(format!("Class file exceeds the {MAX_CLASS_BYTES} byte cap"));
    }
    let class = parse_class(bytes)?;
    let requested = text(args, "graph_id");
    let digest = digest(bytes);
    let graph_id = if requested.is_empty() {
        format!("java-{}-{}", stem(name), &digest[..8])
    } else {
        requested.to_string()
    };
    let mut builder = Builder::new(&graph_id, "java");
    let this_name = class_name(&class.cp, class.this_class);
    let binary = binary_name(&this_name);
    let type_kind = if class.access & ACC_INTERFACE != 0 {
        NodeKind::Interface
    } else {
        NodeKind::Type
    };
    let type_id = match builder.node(
        type_kind,
        &binary,
        vec![
            ("internal_name", s(&this_name)),
            ("binary_name", s(&binary)),
            ("major_version", n(class.major)),
            ("minor_version", n(class.minor)),
            ("access", Arr(access_names(class.access))),
            ("source", s(name)),
        ],
    ) {
        Some(id) => id,
        None => return Err("Class graph has no room for its own type node".into()),
    };
    if class.super_class != 0 {
        let super_name = class_name(&class.cp, class.super_class);
        if let Some(super_id) = builder.node(
            NodeKind::Type,
            &binary_name(&super_name),
            vec![
                ("internal_name", s(&super_name)),
                ("binary_name", s(&binary_name(&super_name))),
                ("external", Bool(true)),
            ],
        ) {
            builder.edge(&type_id, &super_id, EdgeKind::Extends, vec![]);
        }
    }
    for interface in &class.interfaces {
        let interface_name = class_name(&class.cp, *interface);
        if let Some(id) = builder.node(
            NodeKind::Type,
            &binary_name(&interface_name),
            vec![
                ("internal_name", s(&interface_name)),
                ("binary_name", s(&binary_name(&interface_name))),
                ("external", Bool(true)),
                ("role", s("interface")),
            ],
        ) {
            builder.edge(&type_id, &id, EdgeKind::Implements, vec![]);
        }
    }
    let mut methods: Vec<MethodEntry> = Vec::new();
    for member in &class.methods {
        let method_name = utf8(&class.cp, member.name);
        let descriptor = utf8(&class.cp, member.descriptor);
        let kind = if method_name == "<init>" {
            NodeKind::Constructor
        } else {
            NodeKind::Method
        };
        let label = format!("{binary}.{method_name}{descriptor}");
        let method_id = match builder.node(
            kind,
            &label,
            vec![
                ("name", s(&method_name)),
                ("descriptor", s(&descriptor)),
                ("owner", s(&binary)),
                ("access", Arr(access_names(member.access))),
                ("static", Bool(member.access & 0x0008 != 0)),
            ],
        ) {
            Some(id) => id,
            None => break,
        };
        builder.edge(&type_id, &method_id, EdgeKind::Declares, vec![]);
        methods.push(MethodEntry {
            name: method_name.clone(),
            descriptor: descriptor.clone(),
            id: method_id.clone(),
        });
        let (params, return_type) = parse_descriptor(&descriptor);
        for (index, parameter) in params.iter().enumerate() {
            if let Some(id) = builder.node(
                NodeKind::Parameter,
                &format!("{method_name}[{index}]"),
                vec![
                    ("name", s(&format!("arg{index}"))),
                    ("index", n(index)),
                    ("type", s(parameter)),
                    ("owner", s(&label)),
                ],
            ) {
                builder.edge(&method_id, &id, EdgeKind::Declares, vec![]);
                builder.edge(&method_id, &id, EdgeKind::Contains, vec![]);
            }
        }
        if let Some(id) = builder.node(
            NodeKind::Constant,
            &return_type,
            vec![
                ("name", s("returnType")),
                ("type", s(&return_type)),
                ("constant_kind", s("return_type")),
            ],
        ) {
            builder.edge(&method_id, &id, EdgeKind::Contains, vec![("role", s("return_type"))]);
        }
    }
    let mut fields: Vec<(String, String, String, String)> = Vec::new();
    for member in &class.fields {
        let field_name = utf8(&class.cp, member.name);
        let descriptor = utf8(&class.cp, member.descriptor);
        let label = format!("{binary}.{field_name}:{descriptor}");
        let field_id = match builder.node(
            NodeKind::Field,
            &label,
            vec![
                ("name", s(&field_name)),
                ("descriptor", s(&descriptor)),
                ("owner", s(&binary)),
                ("static", Bool(member.access & 0x0008 != 0)),
                ("access", Arr(access_names(member.access))),
                ("external", Bool(false)),
            ],
        ) {
            Some(id) => id,
            None => break,
        };
        builder.edge(&type_id, &field_id, EdgeKind::Declares, vec![]);
        fields.push((binary.clone(), field_name.clone(), descriptor.clone(), field_id));
    }
    for (index, member) in class.methods.iter().enumerate() {
        let Some(entry) = methods.get(index) else {
            break;
        };
        let entry = MethodEntry {
            name: entry.name.clone(),
            descriptor: entry.descriptor.clone(),
            id: entry.id.clone(),
        };
        for attribute in &member.attributes {
            let attribute_name = utf8(&class.cp, attribute.name);
            if attribute_name != "Code" {
                continue;
            }
            let code = parse_code(&attribute.data)?;
            emit_code(
                &mut builder,
                &class,
                &entry,
                &methods,
                &fields,
                &code,
            );
        }
    }
    for (index, member) in class.methods.iter().enumerate() {
        let Some(entry) = methods.get(index) else {
            break;
        };
        let label = format!("{binary}.{}{}", entry.name, entry.descriptor);
        for attribute in &member.attributes {
            let attribute_name = utf8(&class.cp, attribute.name);
            if attribute_name != "RuntimeVisibleAnnotations" {
                continue;
            }
            for (descriptor, elements) in read_annotations(&attribute.data, &class.cp) {
                let values: Vec<Json> = elements
                    .iter()
                    .map(|(name, kind, text)| {
                        obj(vec![
                            ("name", s(name)),
                            ("kind", s(kind)),
                            ("value", s(text)),
                        ])
                    })
                    .collect();
                if let Some(id) = builder.node(
                    NodeKind::Annotation,
                    &descriptor,
                    vec![
                        ("type", s(&descriptor)),
                        ("owner", s(&label)),
                        ("visible", Bool(true)),
                        ("values", Arr(values)),
                    ],
                ) {
                    builder.edge(&id, &entry.id, EdgeKind::Annotates, vec![]);
                }
            }
        }
    }
    for member in &class.fields {
        let field_name = utf8(&class.cp, member.name);
        let descriptor = utf8(&class.cp, member.descriptor);
        let label = format!("{binary}.{field_name}:{descriptor}");
        let field_id = fields
            .iter()
            .find(|entry| entry.1 == field_name && entry.2 == descriptor)
            .map(|entry| entry.3.clone());
        for attribute in &member.attributes {
            let attribute_name = utf8(&class.cp, attribute.name);
            if attribute_name != "RuntimeVisibleAnnotations" {
                continue;
            }
            for (descriptor, elements) in read_annotations(&attribute.data, &class.cp) {
                let values: Vec<Json> = elements
                    .iter()
                    .map(|(name, kind, text)| {
                        obj(vec![
                            ("name", s(name)),
                            ("kind", s(kind)),
                            ("value", s(text)),
                        ])
                    })
                    .collect();
                if let (Some(id), Some(field_id)) = (
                    builder.node(
                        NodeKind::Annotation,
                        &descriptor,
                        vec![
                            ("type", s(&descriptor)),
                            ("owner", s(&label)),
                            ("visible", Bool(true)),
                            ("values", Arr(values)),
                        ],
                    ),
                    field_id.as_ref(),
                ) {
                    builder.edge(&id, field_id, EdgeKind::Annotates, vec![]);
                }
            }
        }
    }
    for attribute in &class.attributes {
        let attribute_name = utf8(&class.cp, attribute.name);
        if attribute_name != "RuntimeVisibleAnnotations" {
            continue;
        }
        for (descriptor, elements) in read_annotations(&attribute.data, &class.cp) {
            let values: Vec<Json> = elements
                .iter()
                .map(|(name, kind, text)| {
                    obj(vec![
                        ("name", s(name)),
                        ("kind", s(kind)),
                        ("value", s(text)),
                    ])
                })
                .collect();
            if let Some(id) = builder.node(
                NodeKind::Annotation,
                &descriptor,
                vec![
                    ("type", s(&descriptor)),
                    ("owner", s(&binary)),
                    ("visible", Bool(true)),
                    ("values", Arr(values)),
                ],
            ) {
                builder.edge(&id, &type_id, EdgeKind::Annotates, vec![]);
            }
        }
    }
    link_resources(&mut builder);
    Ok(builder.finish())
}

/// Emit the blocks, statements, call sites and dataflow of one method.
fn emit_code(
    builder: &mut Builder,
    class: &ClassFile,
    entry: &MethodEntry,
    methods: &[MethodEntry],
    fields: &[(String, String, String, String)],
    code: &CodeInfo,
) {
    let mut lines: Vec<(u16, u16)> = Vec::new();
    let mut local_table: Vec<(u16, u16, u16, u16, u16)> = Vec::new();
    for attribute in &code.attributes {
        let attribute_name = utf8(&class.cp, attribute.name);
        match attribute_name.as_str() {
            "LineNumberTable" => lines = read_line_numbers(&attribute.data),
            "LocalVariableTable" => local_table = read_local_variables(&attribute.data),
            _ => {}
        }
    }
    let mut locals: Vec<(u16, u16, u16, String, String)> = Vec::new();
    for (start, length, name_index, descriptor_index, index) in &local_table {
        let local_name = utf8(&class.cp, *name_index);
        let descriptor = utf8(&class.cp, *descriptor_index);
        let Some(id) = builder.node(
            NodeKind::Local,
            &format!("{local_name}#{index}"),
            vec![
                ("name", s(&local_name)),
                ("descriptor", s(&descriptor)),
                ("index", n(*index)),
                ("start_pc", n(*start)),
                ("length", n(*length)),
                ("method", s(&entry.name)),
            ],
        ) else {
            break;
        };
        builder.edge(&entry.id, &id, EdgeKind::Declares, vec![]);
        builder.edge(&entry.id, &id, EdgeKind::Contains, vec![]);
        locals.push((*start, *length, *index, local_name, id));
    }
    let mut leaders: Vec<usize> = vec![0];
    let mut targets: Vec<usize> = Vec::new();
    let mut pc = 0usize;
    while pc < code.code.len() {
        let op = code.code[pc];
        let length = instruction_length(&code.code, pc);
        for target in branch_targets(&code.code, pc) {
            targets.push(target);
        }
        let next = pc + length;
        if ends_block(op) && next < code.code.len() {
            leaders.push(next);
        }
        pc = next;
    }
    for target in &targets {
        leaders.push(*target);
    }
    leaders.sort();
    leaders.dedup();
    leaders.retain(|leader| *leader < code.code.len());
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    for (index, start) in leaders.iter().enumerate() {
        let end = leaders.get(index + 1).copied().unwrap_or(code.code.len());
        blocks.push((*start, end));
    }
    let mut block_of = vec![0usize; code.code.len()];
    for (index, (start, end)) in blocks.iter().enumerate() {
        for offset in *start..(*end).min(code.code.len()) {
            block_of[offset] = index;
        }
    }
    for (index, (start, end)) in blocks.iter().enumerate() {
        if let Some(id) = builder.node(
            NodeKind::Block,
            &format!("block {start}"),
            vec![
                ("start_pc", n(*start)),
                ("end_pc", n(*end)),
                ("index", n(index)),
                ("method", s(&entry.name)),
            ],
        ) {
            builder.edge(&entry.id, &id, EdgeKind::Contains, vec![("role", s("block"))]);
        }
    }
    for exception in &code.exceptions {
        let catch = if exception.catch_type == 0 {
            "any".to_string()
        } else {
            class_name(&class.cp, exception.catch_type)
        };
        if let Some(id) = builder.node(
            NodeKind::Statement,
            &format!("handler at {}", exception.handler_pc),
            vec![
                ("opcode", s("exception_handler")),
                ("start_pc", n(exception.start_pc)),
                ("end_pc", n(exception.end_pc)),
                ("handler_pc", n(exception.handler_pc)),
                ("catch_type", s(&catch)),
                ("method", s(&entry.name)),
            ],
        ) {
            builder.edge(&entry.id, &id, EdgeKind::Contains, vec![("role", s("handler"))]);
        }
    }
    let mut interp = Interp {
        builder,
        cp: &class.cp,
        this_name: class_name(&class.cp, class.this_class),
        method_id: entry.id.clone(),
        method_label: format!("{}{}", entry.name, entry.descriptor),
        lines,
        locals,
        slots: vec![Slot::of(VType::Unknown); code.max_locals as usize + 4],
        stack: Vec::new(),
        block_of,
        targets,
        methods: methods.to_vec(),
        fields: fields.to_vec(),
    };
    interp.run(&code.code);
}

/// Give every resource node an edge to the code that uses it.
fn link_resources(builder: &mut Builder) {
    let resources: Vec<String> = builder
        .graph_nodes()
        .iter()
        .filter(|node| node.kind == NodeKind::Resource)
        .map(|node| node.id.clone())
        .collect();
    for id in resources {
        let mut targets: Vec<String> = Vec::new();
        let mut frontier = vec![id.clone()];
        let mut seen: Vec<String> = vec![id.clone()];
        while let Some(current) = frontier.pop() {
            let next: Vec<String> = builder
                .graph_edges()
                .iter()
                .filter(|edge| edge.kind == EdgeKind::FlowsTo && edge.from == current)
                .map(|edge| edge.to.clone())
                .collect();
            for target in next {
                let kind = builder.graph_node(&target).map(|node| node.kind);
                if matches!(kind, Some(NodeKind::CallSite) | Some(NodeKind::Statement)) {
                    targets.push(target.clone());
                }
                if !seen.contains(&target) {
                    seen.push(target.clone());
                    frontier.push(target.clone());
                }
            }
        }
        targets.sort();
        targets.dedup();
        for target in targets {
            builder.edge(&id, &target, EdgeKind::ResourceToCode, vec![]);
        }
    }
}
