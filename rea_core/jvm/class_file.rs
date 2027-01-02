//! Class-file reading for the JVM bytecode reader.
//!
//! Every value here comes from the bytes of one class file: the constant
//! pool, the access flags, the member tables and the method bodies. Nothing
//! is loaded, linked, verified or executed.

use super::Result;

/// Largest constant pool this reader accepts.
pub const MAX_CONSTANT_POOL: usize = 65_536;
/// Largest member count (fields or methods) one table may hold.
pub const MAX_MEMBERS: usize = 65_536;
/// Largest code array this reader accepts for one method.
pub const MAX_CODE_BYTES: usize = 65_536;
/// Largest attribute body this reader accepts.
pub const MAX_ATTRIBUTE_BYTES: usize = 1 << 20;
/// Largest exception-handler table one method may hold.
pub const MAX_HANDLERS: usize = 65_536;

/// One constant-pool entry.
#[derive(Clone, Debug)]
pub enum Constant {
    /// The unused zeroth slot, and the second slot of a long or double.
    Unusable,
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    StringRef(u16),
    Field(u16, u16),
    Method(u16, u16),
    InterfaceMethod(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16, u16),
    InvokeDynamic(u16, u16),
    Module(u16),
    Package(u16),
}

/// One exception-handler entry of a `Code` attribute.
#[derive(Clone, Debug)]
pub struct Handler {
    pub start_pc: u16,
    pub end_pc: u16,
    pub handler_pc: u16,
    /// Zero means the handler catches every throwable.
    pub catch_type: u16,
}

/// The `Code` attribute of one method.
#[derive(Clone, Debug)]
pub struct Code {
    pub max_stack: u16,
    pub max_locals: u16,
    /// The instruction bytes, copied out of the file.
    pub bytes: Vec<u8>,
    /// File offset of the first instruction byte.
    pub offset: usize,
    pub handlers: Vec<Handler>,
}

/// One field or method of a class.
#[derive(Clone, Debug)]
pub struct Member {
    pub access_flags: u16,
    pub name: String,
    pub descriptor: String,
    pub name_index: u16,
    pub descriptor_index: u16,
    /// The `Code` attribute of a method, when the method has a body.
    pub code: Option<Code>,
    /// `LineNumberTable` pairs, in file order.
    pub line_numbers: Vec<(u16, u16)>,
}

/// One bootstrap method of the `BootstrapMethods` attribute.
#[derive(Clone, Debug)]
pub struct BootstrapMethod {
    pub handle_index: u16,
    pub arguments: Vec<u16>,
}

/// One parsed class file.
#[derive(Clone, Debug)]
pub struct ClassFile {
    pub minor_version: u16,
    pub major_version: u16,
    /// Constant pool; entry `n` of the file is `pool[n]`.
    pub pool: Vec<Constant>,
    pub access_flags: u16,
    pub this_class: u16,
    pub super_class: u16,
    pub interfaces: Vec<u16>,
    pub fields: Vec<Member>,
    pub methods: Vec<Member>,
    pub bootstrap_methods: Vec<BootstrapMethod>,
}

/// A bounded cursor over the class-file bytes.
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub fn at(&self) -> usize {
        self.at
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.at())
    }

    pub fn u1(&mut self) -> Result<u8> {
        let start = self.at();
        if self.skip(1).is_err() {
            return Err("Class file ended before a byte was read".into());
        }
        Ok(self.bytes[start])
    }

    pub fn u2(&mut self) -> Result<u16> {
        let raw = self.take(2)?;
        Ok(u16::from_be_bytes([raw[0], raw[1]]))
    }

    pub fn u4(&mut self) -> Result<u32> {
        let raw = self.take(4)?;
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    pub fn u8(&mut self) -> Result<u64> {
        let raw = self.take(8)?;
        Ok(u64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]))
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let start = self.at();
        self.skip(count)?;
        Ok(&self.bytes[start..self.at()])
    }

    pub fn skip(&mut self, count: usize) -> Result<()> {
        if count > self.remaining() {
            return Err("Class file ended before the declared bytes were read".into());
        }
        self.at = self.at().checked_add(count).ok_or("Class file offset overflow")?;
        Ok(())
    }
}

/// Parse one class file.
pub fn parse(bytes: &[u8]) -> Result<ClassFile> {
    let mut reader = Reader::new(bytes);
    let magic = reader.u4()?;
    if magic != 0xCAFE_BABE {
        return Err("The bytes are not a class file.".into());
    }
    let minor_version = reader.u2()?;
    let major_version = reader.u2()?;
    // The class-file version range is the one the artifact report already
    // applies in `core::field_records::class_file`: major 45 through 69.
    // Both readers must agree on which bytes are a class file, so the same
    // bound is applied here before any method body is read.
    if !(45..=69).contains(&major_version) {
        return Err(format!(
            "Class file version {major_version}.{minor_version} is outside the range this reader supports."
        ));
    }
    let pool = read_pool(&mut reader)?;
    let access_flags = reader.u2()?;
    let this_class = reader.u2()?;
    let super_class = reader.u2()?;
    let interface_count = reader.u2()? as usize;
    if interface_count > MAX_MEMBERS {
        return Err("Class file interface count exceeds the reader bound.".into());
    }
    let mut interfaces = Vec::with_capacity(interface_count);
    for _ in 0..interface_count {
        interfaces.push(reader.u2()?);
    }
    let fields = read_members(&mut reader, &pool)?;
    let methods = read_members(&mut reader, &pool)?;
    let mut bootstrap_methods = Vec::new();
    let attribute_count = reader.u2()? as usize;
    if attribute_count > 4096 {
        return Err("Class file attribute count exceeds the reader bound.".into());
    }
    for _ in 0..attribute_count {
        let name_index = reader.u2()?;
        let length = reader.u4()? as usize;
        if length > MAX_ATTRIBUTE_BYTES {
            return Err("Class file attribute length exceeds the reader bound.".into());
        }
        if pool_text(&pool, name_index).as_deref() == Some("BootstrapMethods") {
            let body = reader.take(length)?;
            bootstrap_methods = read_bootstrap_methods(body)?;
        } else {
            reader.skip(length)?;
        }
    }
    Ok(ClassFile {
        minor_version,
        major_version,
        pool,
        access_flags,
        this_class,
        super_class,
        interfaces,
        fields,
        methods,
        bootstrap_methods,
    })
}

fn read_pool(reader: &mut Reader<'_>) -> Result<Vec<Constant>> {
    let count = reader.u2()? as usize;
    if count == 0 || count > MAX_CONSTANT_POOL {
        return Err("Class file constant pool count is outside the reader bound.".into());
    }
    let mut pool: Vec<Constant> = vec![Constant::Unusable];
    let mut index = 1usize;
    while index < count {
        let tag = reader.u1()?;
        // A long or a double takes two constant-pool slots: the entry, and the
        // unusable slot that follows it.
        let mut width = 1usize;
        let entry = match tag {
            1 => {
                let length = reader.u2()? as usize;
                let raw = reader.take(length)?;
                Constant::Utf8(decode_modified_utf8(raw)?)
            }
            3 => Constant::Integer(reader.u4()? as i32),
            4 => Constant::Float(f32::from_bits(reader.u4()?)),
            5 => {
                let value = reader.u8()? as i64;
                width = 2;
                Constant::Long(value)
            }
            6 => {
                let value = reader.u8()?;
                width = 2;
                Constant::Double(f64::from_bits(value))
            }
            7 => Constant::Class(reader.u2()?),
            8 => Constant::StringRef(reader.u2()?),
            9 => {
                let class = reader.u2()?;
                let name_and_type = reader.u2()?;
                Constant::Field(class, name_and_type)
            }
            10 => {
                let class = reader.u2()?;
                let name_and_type = reader.u2()?;
                Constant::Method(class, name_and_type)
            }
            11 => {
                let class = reader.u2()?;
                let name_and_type = reader.u2()?;
                Constant::InterfaceMethod(class, name_and_type)
            }
            12 => {
                let name = reader.u2()?;
                let descriptor = reader.u2()?;
                Constant::NameAndType(name, descriptor)
            }
            15 => {
                let kind = reader.u1()?;
                let index = reader.u2()?;
                Constant::MethodHandle(kind, index)
            }
            16 => Constant::MethodType(reader.u2()?),
            17 => {
                let bootstrap = reader.u2()?;
                let name_and_type = reader.u2()?;
                Constant::Dynamic(bootstrap, name_and_type)
            }
            18 => {
                let bootstrap = reader.u2()?;
                let name_and_type = reader.u2()?;
                Constant::InvokeDynamic(bootstrap, name_and_type)
            }
            19 => Constant::Module(reader.u2()?),
            20 => Constant::Package(reader.u2()?),
            other => return Err(format!("Class file constant pool tag {other} is not defined.")),
        };
        pool.push(entry);
        for _ in 1..width {
            pool.push(Constant::Unusable);
        }
        index += width;
    }
    Ok(pool)
}

fn read_members(reader: &mut Reader<'_>, pool: &[Constant]) -> Result<Vec<Member>> {
    let count = reader.u2()? as usize;
    if count > MAX_MEMBERS {
        return Err("Class file member count exceeds the reader bound.".into());
    }
    let mut members = Vec::with_capacity(count);
    for _ in 0..count {
        let access_flags = reader.u2()?;
        let name_index = reader.u2()?;
        let descriptor_index = reader.u2()?;
        let attribute_count = reader.u2()? as usize;
        if attribute_count > 4096 {
            return Err("Class file member attribute count exceeds the reader bound.".into());
        }
        let mut code = None;
        let mut line_numbers = Vec::new();
        for _ in 0..attribute_count {
            let attribute_name = reader.u2()?;
            let length = reader.u4()? as usize;
            if length > MAX_ATTRIBUTE_BYTES {
                return Err("Class file member attribute length exceeds the reader bound.".into());
            }
            match pool_text(pool, attribute_name).as_deref() {
                Some("Code") => {
                    let body_at = reader.at();
                    let body = reader.take(length)?;
                    code = Some(read_code(body, body_at)?);
                }
                Some("LineNumberTable") => {
                    let body = reader.take(length)?;
                    line_numbers = read_line_numbers(body)?;
                }
                _ => reader.skip(length)?,
            }
        }
        members.push(Member {
            access_flags,
            name: pool_text(pool, name_index).unwrap_or_default(),
            descriptor: pool_text(pool, descriptor_index).unwrap_or_default(),
            name_index,
            descriptor_index,
            code,
            line_numbers,
        });
    }
    Ok(members)
}

fn read_code(body: &[u8], body_at: usize) -> Result<Code> {
    let mut reader = Reader::new(body);
    let max_stack = reader.u2()?;
    let max_locals = reader.u2()?;
    let length = reader.u4()? as usize;
    if length > MAX_CODE_BYTES {
        return Err("Class file method code length exceeds the reader bound.".into());
    }
    // `body_at` is the file offset of the attribute body. The cursor now
    // sits on the first instruction byte.
    let offset = body_at
        .checked_add(reader.at())
        .ok_or("Class file code offset overflow")?;
    let bytes = reader.take(length)?.to_vec();
    let handler_count = reader.u2()? as usize;
    if handler_count > MAX_HANDLERS {
        return Err("Class file exception-handler count exceeds the reader bound.".into());
    }
    let mut handlers = Vec::with_capacity(handler_count);
    for _ in 0..handler_count {
        handlers.push(Handler {
            start_pc: reader.u2()?,
            end_pc: reader.u2()?,
            handler_pc: reader.u2()?,
            catch_type: reader.u2()?,
        });
    }
    let unread = reader.remaining();
    reader.skip(unread)?;
    Ok(Code { max_stack, max_locals, bytes, offset, handlers })
}

fn read_line_numbers(body: &[u8]) -> Result<Vec<(u16, u16)>> {
    let mut reader = Reader::new(body);
    let count = reader.u2()? as usize;
    if count > MAX_HANDLERS {
        return Err("Class file line-number table exceeds the reader bound.".into());
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let start_pc = reader.u2()?;
        let line_number = reader.u2()?;
        rows.push((start_pc, line_number));
    }
    let unread = reader.remaining();
    reader.skip(unread)?;
    Ok(rows)
}

fn read_bootstrap_methods(body: &[u8]) -> Result<Vec<BootstrapMethod>> {
    let mut reader = Reader::new(body);
    let count = reader.u2()? as usize;
    if count > MAX_MEMBERS {
        return Err("Class file bootstrap-method count exceeds the reader bound.".into());
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let handle_index = reader.u2()?;
        let argument_count = reader.u2()? as usize;
        if argument_count > 255 {
            return Err("Class file bootstrap-method argument count exceeds the reader bound.".into());
        }
        let mut arguments = Vec::with_capacity(argument_count);
        for _ in 0..argument_count {
            arguments.push(reader.u2()?);
        }
        rows.push(BootstrapMethod { handle_index, arguments });
    }
    let unread = reader.remaining();
    reader.skip(unread)?;
    Ok(rows)
}

/// The modified UTF-8 form a class file stores: NUL is two bytes and
/// supplementary characters are two three-byte sequences.
fn decode_modified_utf8(raw: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut at = 0usize;
    while at < raw.len() {
        let first = raw[at];
        if first < 0x80 {
            if first == 0 {
                return Err("Class file string holds a raw NUL byte.".into());
            }
            out.push(first as char);
            at += 1;
            continue;
        }
        if first & 0xE0 == 0xC0 {
            let second = *raw.get(at + 1).ok_or("Class file string ended inside a two-byte sequence")?;
            if second & 0xC0 != 0x80 {
                return Err("Class file string holds a malformed two-byte sequence.".into());
            }
            let value = ((first as u32 & 0x1F) << 6) | (second as u32 & 0x3F);
            out.push(char::from_u32(value).ok_or("Class file string holds an invalid code point")?);
            at += 2;
            continue;
        }
        if first & 0xF0 == 0xE0 {
            let second = *raw.get(at + 1).ok_or("Class file string ended inside a three-byte sequence")?;
            let third = *raw.get(at + 2).ok_or("Class file string ended inside a three-byte sequence")?;
            if second & 0xC0 != 0x80 || third & 0xC0 != 0x80 {
                return Err("Class file string holds a malformed three-byte sequence.".into());
            }
            let value = ((first as u32 & 0x0F) << 12) | ((second as u32 & 0x3F) << 6) | (third as u32 & 0x3F);
            out.push(char::from_u32(value).ok_or("Class file string holds an invalid code point")?);
            at += 3;
            continue;
        }
        return Err("Class file string holds a byte that no sequence starts with.".into());
    }
    Ok(out)
}

/// The text of a `Utf8` constant.
pub fn pool_text(pool: &[Constant], index: u16) -> Option<String> {
    super::decode::utf8_text(pool, index)
}

/// The name of a `Class` constant, in internal form.
pub fn class_internal(pool: &[Constant], index: u16) -> Option<String> {
    match pool.get(index as usize)? {
        Constant::Class(name) => pool_text(pool, *name),
        _ => None,
    }
}

/// The name of a `Class` constant, in dotted form.
pub fn class_dotted(pool: &[Constant], index: u16) -> Option<String> {
    let internal = class_internal(pool, index)?;
    Some(internal.replace('/', "."))
}

/// The `name` and `descriptor` of a `NameAndType` constant.
pub fn name_and_type(pool: &[Constant], index: u16) -> Option<(String, String)> {
    match pool.get(index as usize)? {
        Constant::NameAndType(name, descriptor) => {
            Some((pool_text(pool, *name)?, pool_text(pool, *descriptor)?))
        }
        _ => None,
    }
}

/// One resolved member reference.
#[derive(Clone, Debug)]
pub struct MemberRef {
    pub class: String,
    pub name: String,
    pub descriptor: String,
    /// True when the reference names a field.
    pub is_field: bool,
    /// True when the reference names an interface method.
    pub is_interface: bool,
}

/// Resolve a field, method or interface-method constant.
pub fn member_ref(pool: &[Constant], index: u16) -> Option<MemberRef> {
    let (class_index, name_and_type_index, is_field, is_interface) = match pool.get(index as usize)? {
        Constant::Field(class, name_and_type) => (*class, *name_and_type, true, false),
        Constant::Method(class, name_and_type) => (*class, *name_and_type, false, false),
        Constant::InterfaceMethod(class, name_and_type) => (*class, *name_and_type, false, true),
        _ => return None,
    };
    let (name, descriptor) = name_and_type(pool, name_and_type_index)?;
    Some(MemberRef {
        class: class_dotted(pool, class_index).unwrap_or_default(),
        name,
        descriptor,
        is_field,
        is_interface,
    })
}

/// The literal text of a loadable constant.
pub fn constant_literal(pool: &[Constant], index: u16) -> Option<String> {
    match pool.get(index as usize)? {
        Constant::Integer(value) => Some(value.to_string()),
        Constant::Float(value) => Some(format_float(*value as f64)),
        Constant::Long(value) => Some(format!("{value}L")),
        Constant::Double(value) => Some(format_float(*value)),
        Constant::StringRef(text_index) => Some(quote(&pool_text(pool, *text_index)?)),
        Constant::Class(_) => class_dotted(pool, index).map(|name| format!("{name}.class")),
        Constant::MethodType(descriptor) => pool_text(pool, *descriptor).map(|text| format!("MethodType({text})")),
        Constant::MethodHandle(kind, reference) => Some(format!("MethodHandle(kind {kind}, ref #{reference})")),
        // `ldc` may load a dynamic constant. The two indexes are the
        // bootstrap-method slot and the name-and-type of the value.
        Constant::Dynamic(bootstrap, name_and_type_index) => {
            let (name, descriptor) = name_and_type(pool, *name_and_type_index)?;
            Some(format!("dynamic #{bootstrap} {name}{descriptor}"))
        }
        _ => None,
    }
}

/// Names stored in `Module` and `Package` constants, in pool order.
///
/// These constants are not loadable by `ldc`. The class summary publishes
/// them beside the class name. A class whose pool has neither kind gets two
/// empty lists.
pub fn module_and_package_names(pool: &[Constant]) -> (Vec<String>, Vec<String>) {
    let mut modules = Vec::new();
    let mut packages = Vec::new();
    for entry in pool {
        match entry {
            Constant::Module(index) => {
                if let Some(name) = pool_text(pool, *index) {
                    modules.push(name);
                }
            }
            Constant::Package(index) => {
                if let Some(name) = pool_text(pool, *index) {
                    packages.push(name);
                }
            }
            _ => {}
        }
    }
    (modules, packages)
}

/// Render a float or double the way the class file stores it.
pub fn format_float(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() { "-Infinity".into() } else { "Infinity".into() };
    }
    if value == value.trunc() && value.abs() < 1e16 {
        return format!("{value:.1}");
    }
    let mut text = format!("{value}");
    if !text.contains('.') && !text.contains('E') && !text.contains('e') {
        text.push_str(".0");
    }
    text
}

/// Quote a string the way the decompiled body prints it.
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// The parameter types and return type of a method descriptor.
pub fn parse_method_descriptor(descriptor: &str) -> Option<(Vec<String>, String)> {
    let bytes = descriptor.as_bytes();
    if bytes.first() != Some(&b'(') {
        return None;
    }
    let mut at = 1usize;
    let mut parameters = Vec::new();
    while at < bytes.len() && bytes[at] != b')' {
        let start = at;
        while at < bytes.len() && bytes[at] == b'[' {
            at += 1;
        }
        if at >= bytes.len() {
            return None;
        }
        let kind = match bytes[at] {
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b'V' => {
                at += 1;
            }
            b'L' => {
                let end = descriptor[at..].find(';')? + at;
                at = end + 1;
            }
            _ => return None,
        };
        let _ = kind;
        parameters.push(descriptor[start..at].to_owned());
    }
    if at >= bytes.len() || bytes[at] != b')' {
        return None;
    }
    let return_type = descriptor[at + 1..].to_owned();
    Some((parameters, return_type))
}

/// The slots a method descriptor occupies in the local-variable array.
pub fn descriptor_slots(descriptor: &str) -> usize {
    let Some((parameters, return_type)) = parse_method_descriptor(descriptor) else {
        return 0;
    };
    let mut slots = 0usize;
    for parameter in &parameters {
        slots += if parameter == "J" || parameter == "D" { 2 } else { 1 };
    }
    if return_type != "V" {
        slots += if return_type == "J" || return_type == "D" { 2 } else { 1 };
    }
    slots
}

/// The value kind a field descriptor carries.
pub fn descriptor_kind(descriptor: &str) -> &'static str {
    match descriptor {
        "J" => "long",
        "F" => "float",
        "D" => "double",
        "V" => "void",
        "L" | "[" => "reference",
        _ => "int",
    }
}

/// The internal name of a type descriptor.
pub fn descriptor_internal(descriptor: &str) -> String {
    if let Some(rest) = descriptor.strip_prefix('L') {
        return rest.strip_suffix(';').unwrap_or(rest).to_owned();
    }
    descriptor.to_owned()
}
