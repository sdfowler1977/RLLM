//! White-room C type-declaration parser for define_native_data_types.
//!
//! Parses caller-authored C `struct`, `union`, `enum` and `typedef`
//! declarations and computes a target-ABI layout (offsets, sizes,
//! alignment). It performs no I/O; persistence is the caller's concern.
#![allow(dead_code)]

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind { Struct, Union, Enum, Typedef }

impl Kind {
    pub fn text(self) -> &'static str {
        match self { Kind::Struct => "struct", Kind::Union => "union", Kind::Enum => "enum", Kind::Typedef => "typedef" }
    }
}

#[derive(Clone)]
pub struct Field {
    pub ordinal: usize,
    pub name: Option<String>,
    pub offset: u64,
    pub size: Option<u64>,
    pub type_id: String,
    pub bit_size: Option<u64>,
    pub bit_offset: Option<u64>,
}

#[derive(Clone)]
pub struct FnParam { pub name: Option<String>, pub ty: String }

#[derive(Clone)]
pub struct FnDef {
    pub return_type: String,
    pub params: Vec<FnParam>,
    pub varargs: bool,
    pub calling_convention: String,
}

#[derive(Clone)]
pub struct TypeDef {
    pub name: String,
    pub kind: Kind,
    pub size: Option<u64>,
    pub align: Option<u64>,
    pub packing_enabled: bool,
    pub fields: Vec<Field>,
    pub members: Vec<(String, String)>,
    pub referenced_type: Option<String>,
    pub function_definition: Option<FnDef>,
}

#[derive(Clone)]
pub struct Dropped { pub qualifier: String, pub line: usize, pub column: usize }

pub struct Parsed { pub types: Vec<TypeDef>, pub dropped: Vec<Dropped> }

#[derive(Clone, Copy)]
pub struct Abi { pub pointer: u64, pub long: u64, pub wchar: u64, pub ldouble: u64 }

impl Abi {
    pub fn for_target(architecture: &str, format: &str) -> Abi {
        let sixty_four = matches!(architecture, "x86_64" | "aarch64" | "arm64" | "riscv64" | "mips64" | "ppc64" | "ppc64le" | "s390x" | "loongarch64");
        let windows = format == "pe";
        Abi {
            pointer: if sixty_four { 8 } else { 4 },
            // LP64 everywhere except Windows LLP64, where long is 4.
            long: if sixty_four && !windows { 8 } else { 4 },
            wchar: if windows { 2 } else { 4 },
            ldouble: if sixty_four && !windows { 16 } else { 8 },
        }
    }
}

struct Token { text: String, line: usize, column: usize }

fn tokenize(source: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let bytes: Vec<char> = source.chars().collect();
    let mut index = 0usize;
    let mut line = 1usize;
    let mut column = 1usize;
    let advance = |c: char, line: &mut usize, column: &mut usize| {
        if c == '\n' { *line += 1; *column = 1; } else { *column += 1; }
    };
    while index < bytes.len() {
        let c = bytes[index];
        if c == '/' && index + 1 < bytes.len() && bytes[index + 1] == '/' {
            while index < bytes.len() && bytes[index] != '\n' { index += 1; }
            continue;
        }
        if c == '/' && index + 1 < bytes.len() && bytes[index + 1] == '*' {
            index += 2; column += 2;
            while index + 1 < bytes.len() && !(bytes[index] == '*' && bytes[index + 1] == '/') {
                advance(bytes[index], &mut line, &mut column);
                index += 1;
            }
            index += 2; column += 2;
            continue;
        }
        if c.is_whitespace() { advance(c, &mut line, &mut column); index += 1; continue; }
        let (start_line, start_column) = (line, column);
        if c.is_alphabetic() || c == '_' {
            let mut text = String::new();
            while index < bytes.len() && (bytes[index].is_alphanumeric() || bytes[index] == '_') {
                text.push(bytes[index]); advance(bytes[index], &mut line, &mut column); index += 1;
            }
            tokens.push(Token { text, line: start_line, column: start_column });
            continue;
        }
        if c.is_ascii_digit() {
            let mut text = String::new();
            while index < bytes.len() && (bytes[index].is_alphanumeric() || bytes[index] == 'x' || bytes[index] == 'X') {
                text.push(bytes[index]); advance(bytes[index], &mut line, &mut column); index += 1;
            }
            tokens.push(Token { text, line: start_line, column: start_column });
            continue;
        }
        // single-character punctuator
        tokens.push(Token { text: c.to_string(), line: start_line, column: start_column });
        advance(c, &mut line, &mut column);
        index += 1;
    }
    tokens
}

struct Parser<'a> {
    tokens: &'a [Token],
    position: usize,
    env: &'a mut Env,
    dropped: Vec<Dropped>,
    depth: u64,
}

const MAX_DECL_DEPTH: u64 = 64;

/// Resolution environment: known type ids -> (size, align).
pub struct Env {
    pub abi: Abi,
    types: std::collections::BTreeMap<String, (Option<u64>, u64)>,
}

impl Env {
    pub fn new(abi: Abi, existing: &[(String, Option<u64>, u64)]) -> Env {
        let mut types = std::collections::BTreeMap::new();
        for (id, size, align) in existing { types.insert(id.clone(), (*size, *align)); }
        Env { abi, types }
    }
    fn insert(&mut self, id: &str, size: Option<u64>, align: u64) { self.types.insert(id.to_owned(), (size, align)); }
    fn known(&self, id: &str) -> Option<(Option<u64>, u64)> { self.types.get(id).copied() }
}

const QUALIFIERS: &[&str] = &["const", "volatile", "restrict", "__unaligned", "__w64"];

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> { self.tokens.get(self.position) }
    fn peek_text(&self) -> &str { self.peek().map(|t| t.text.as_str()).unwrap_or("") }
    fn next(&mut self) -> Option<&Token> { let t = self.tokens.get(self.position); if t.is_some() { self.position += 1; } t }
    fn expect(&mut self, text: &str) -> Result<(), String> {
        match self.next() {
            Some(token) if token.text == text => Ok(()),
            Some(token) => Err(format!("Expected {text:?} but found {:?} at line {} column {}", token.text, token.line, token.column)),
            None => Err(format!("Expected {text:?} but reached the end of the declarations")),
        }
    }
    fn eat_qualifiers(&mut self) {
        loop {
            let text = self.peek_text().to_owned();
            if QUALIFIERS.contains(&text.as_str()) {
                let token = self.peek().unwrap();
                self.dropped.push(Dropped { qualifier: text.clone(), line: token.line, column: token.column });
                self.position += 1;
            } else { break; }
        }
    }

    fn scalar_id(name: &str) -> Option<&'static str> {
        Some(match name {
            "void" => "void",
            "char" => "char", "signed char" => "schar", "unsigned char" => "uchar",
            "bool" | "_Bool" => "bool",
            "short" | "short int" | "signed short" => "short", "unsigned short" => "ushort",
            "int" | "signed" | "signed int" => "int", "unsigned" | "unsigned int" => "uint",
            "long" | "long int" => "long", "unsigned long" => "ulong",
            "long long" | "long long int" => "longlong", "unsigned long long" => "ulonglong",
            "float" => "float", "double" => "double", "long double" => "longdouble",
            "int8_t" => "i8", "uint8_t" => "u8", "int16_t" => "i16", "uint16_t" => "u16",
            "int32_t" => "i32", "uint32_t" => "u32", "int64_t" => "i64", "uint64_t" => "u64",
            "size_t" => "size_t", "ssize_t" => "ssize_t", "ptrdiff_t" => "ptrdiff_t",
            "intptr_t" => "intptr_t", "uintptr_t" => "uintptr_t", "wchar_t" => "wchar_t",
            _ => return None,
        })
    }

    fn scalar_layout(&self, canonical: &str) -> (u64, u64) {
        let abi = self.env.abi;
        let size = match canonical {
            "void" => 0,
            "char" | "schar" | "uchar" | "bool" | "i8" | "u8" => 1,
            "short" | "ushort" | "i16" | "u16" | "wchar_t" if canonical == "wchar_t" => abi.wchar,
            "short" | "ushort" | "i16" | "u16" => 2,
            "int" | "uint" | "i32" | "u32" | "float" => 4,
            "long" | "ulong" => abi.long,
            "longlong" | "ulonglong" | "i64" | "u64" | "double" => 8,
            "longdouble" => abi.ldouble,
            "size_t" | "ssize_t" | "ptrdiff_t" | "intptr_t" | "uintptr_t" => abi.pointer,
            "wchar_t" => abi.wchar,
            _ => 0,
        };
        (size, if size == 0 { 1 } else { size })
    }

    /// Parse a base type specifier (no declarator). Returns (id, size, align).
    fn parse_base_type(&mut self) -> Result<(String, Option<u64>, u64), String> {
        self.eat_qualifiers();
        let first = self.peek_text().to_owned();
        if first == "struct" || first == "union" || first == "enum" {
            self.position += 1;
            // Possible tag then optional body, or just a reference.
            let tag = if self.peek().map(|t| is_identifier(&t.text)).unwrap_or(false) && self.peek_text() != "{" {
                Some(self.next().unwrap().text.clone())
            } else { None };
            if self.peek_text() == "{" {
                // definition inline
                let name = tag.clone().ok_or_else(|| "Anonymous aggregate requires a typedef name".to_string())?;
                let def = self.parse_aggregate_body(&name, &first)?;
                let id = format!("/rea_caller_defined/{name}");
                self.env.insert(&id, def.size, def.align.unwrap_or(1));
                PENDING.with(|p| p.borrow_mut().push(def));
                let (size, align) = self.env.known(&id).unwrap();
                return Ok((id, size, align));
            }
            let name = tag.ok_or_else(|| format!("{first} reference needs a tag"))?;
            let id = format!("/rea_caller_defined/{name}");
            let (size, align) = self.env.known(&id).ok_or_else(|| format!("Unknown type {first} {name}"))?;
            return Ok((id, size, align));
        }
        // scalar: accept multi-word scalar specifiers (unsigned long long, etc.)
        let mut words: Vec<String> = Vec::new();
        while is_identifier(self.peek_text()) && Self::is_type_word(self.peek_text()) {
            words.push(self.next().unwrap().text.clone());
            if Self::scalar_id(&words.join(" ")).is_some() && !Self::is_type_word(self.peek_text()) { break; }
        }
        if words.is_empty() {
            // maybe a previously-defined typedef name
            let name = self.peek_text().to_owned();
            if name.is_empty() || !is_identifier(&name) { return Err(format!("Expected a type but found {name:?}")); }
            self.position += 1;
            let id = format!("/rea_caller_defined/{name}");
            if let Some((size, align)) = self.env.known(&id) { return Ok((id, size, align)); }
            return Err(format!("Unknown type {name:?}"));
        }
        let joined = words.join(" ");
        if let Some(canonical) = Self::scalar_id(&joined) {
            let (size, align) = self.scalar_layout(canonical);
            let id = format!("/{joined}");
            return Ok((id, Some(size), align));
        }
        // single-word typedef name captured as a type word
        let id = format!("/rea_caller_defined/{joined}");
        if let Some((size, align)) = self.env.known(&id) { return Ok((id, size, align)); }
        Err(format!("Unknown type {joined:?}"))
    }

    fn is_type_word(word: &str) -> bool {
        matches!(word, "void"|"char"|"signed"|"unsigned"|"short"|"int"|"long"|"float"|"double"|"bool"|"_Bool"|
            "int8_t"|"uint8_t"|"int16_t"|"uint16_t"|"int32_t"|"uint32_t"|"int64_t"|"uint64_t"|
            "size_t"|"ssize_t"|"ptrdiff_t"|"intptr_t"|"uintptr_t"|"wchar_t")
    }

    fn parse_aggregate_body(&mut self, name: &str, keyword: &str) -> Result<TypeDef, String> {
        if keyword == "enum" { return self.parse_enum_body(name); }
        self.depth += 1;
        if self.depth > MAX_DECL_DEPTH {
            return Err(format!("Declaration nesting exceeds the maximum depth of {MAX_DECL_DEPTH}"));
        }
        // Forward-declare so a member may reference this aggregate by pointer.
        let self_align = self.env.abi.pointer;
        self.env.insert(&format!("/rea_caller_defined/{name}"), None, self_align);
        self.expect("{")?;
        let is_union = keyword == "union";
        let mut fields: Vec<Field> = Vec::new();
        let mut offset = 0u64;
        let mut max_align = 1u64;
        let mut bit_cursor_unit_offset: Option<u64> = None;
        let mut bit_cursor_bits = 0u64;
        let mut bit_unit_size = 0u64;
        let mut ordinal = 0usize;
        while self.peek_text() != "}" {
            if self.peek().is_none() { return Err("Unterminated aggregate body".into()); }
            let (base_id, base_size, base_align) = self.parse_base_type()?;
            loop {
                self.eat_qualifiers();
                // function pointer member: ( * name ) ( params )
                let mut pointer_depth = 0u64;
                while self.peek_text() == "*" { self.position += 1; self.eat_qualifiers(); pointer_depth += 1; }
                let mut member_name: Option<String> = None;
                let mut type_id = base_id.clone();
                let mut member_size = base_size;
                let mut member_align = base_align;
                let mut is_fnptr = false;
                if self.peek_text() == "(" {
                    // function pointer: (*name)(params)
                    self.expect("(")?;
                    while self.peek_text() == "*" { self.position += 1; }
                    if is_identifier(self.peek_text()) { member_name = Some(self.next().unwrap().text.clone()); }
                    self.expect(")")?;
                    self.skip_parameter_list()?;
                    is_fnptr = true;
                    type_id = format!("{base_id} (*)()");
                    member_size = Some(self.env.abi.pointer);
                    member_align = self.env.abi.pointer;
                } else {
                    if is_identifier(self.peek_text()) { member_name = Some(self.next().unwrap().text.clone()); }
                }
                if pointer_depth > 0 && !is_fnptr {
                    for _ in 0..pointer_depth { type_id.push_str(" *"); }
                    member_size = Some(self.env.abi.pointer);
                    member_align = self.env.abi.pointer;
                }
                // array suffix
                let mut array_count: Option<u64> = None;
                while self.peek_text() == "[" {
                    self.expect("[")?;
                    let count = parse_integer(self.peek_text()).ok_or_else(|| format!("Array length must be an integer, found {:?}", self.peek_text()))?;
                    self.position += 1;
                    self.expect("]")?;
                    array_count = Some(array_count.unwrap_or(1).checked_mul(count).ok_or_else(|| "Array dimensions overflow a 64-bit size".to_string())?);
                }
                // bitfield
                let mut bit_size: Option<u64> = None;
                if self.peek_text() == ":" {
                    self.expect(":")?;
                    let bits = parse_integer(self.peek_text()).ok_or_else(|| format!("Bit-field width must be an integer, found {:?}", self.peek_text()))?;
                    self.position += 1;
                    bit_size = Some(bits);
                }
                let element_size = member_size;
                if let Some(bits) = bit_size {
                    let base_bits = member_size.unwrap_or(0).saturating_mul(8);
                    if member_size.is_none() || base_bits == 0 {
                        return Err("A bit-field must have an integer base type with a known width".to_string());
                    }
                    if bits > base_bits {
                        return Err(format!("Bit-field width {bits} exceeds its base type width of {base_bits} bits"));
                    }
                }
                if bit_size.is_none() && member_size.is_none() {
                    return Err(format!("Member {} has an incomplete type ({}); a struct or union cannot contain itself or an undefined type by value", member_name.clone().unwrap_or_else(|| "<anonymous>".to_string()), base_id));
                }
                let total_size = match (array_count, element_size) { (Some(count), Some(size)) => Some(count.checked_mul(size).ok_or_else(|| "Array size overflows a 64-bit byte count".to_string())?), (None, size) => size, _ => None };

                let field_offset;
                let mut field_bit_offset = None;
                if let Some(bits) = bit_size {
                    let unit = element_size.unwrap_or(4).max(1);
                    if is_union {
                        field_offset = 0; field_bit_offset = Some(0);
                    } else {
                        let unit_bits = unit * 8;
                        if bits == 0 {
                            offset = align_up(offset, member_align.max(1));
                            bit_cursor_unit_offset = None;
                            bit_cursor_bits = 0;
                            max_align = max_align.max(member_align.max(1));
                            if self.peek_text() == "," { self.position += 1; continue; }
                            self.expect(";")?;
                            break;
                        }
                        let need_new = match bit_cursor_unit_offset {
                            Some(start) if bit_unit_size == unit && bit_cursor_bits + bits <= unit_bits && start % member_align.max(1) == 0 => false,
                            _ => true,
                        };
                        if need_new {
                            offset = align_up(offset, member_align.max(1));
                            bit_cursor_unit_offset = Some(offset);
                            bit_cursor_bits = 0;
                            bit_unit_size = unit;
                            offset += unit;
                        }
                        field_offset = bit_cursor_unit_offset.unwrap_or(offset.saturating_sub(unit));
                        field_bit_offset = Some(bit_cursor_bits);
                        bit_cursor_bits += bits;
                    }
                    max_align = max_align.max(member_align.max(1));
                } else {
                    bit_cursor_unit_offset = None;
                    bit_cursor_bits = 0;
                    let align = member_align.max(1);
                    if is_union {
                        field_offset = 0;
                    } else {
                        offset = align_up(offset, align);
                        field_offset = offset;
                        offset += total_size.unwrap_or(0);
                    }
                    max_align = max_align.max(align);
                }
                if is_union {
                    offset = offset.max(total_size.unwrap_or(0));
                }

                fields.push(Field {
                    ordinal,
                    name: member_name,
                    offset: field_offset,
                    size: if bit_size.is_some() { element_size } else { total_size },
                    type_id,
                    bit_size,
                    bit_offset: field_bit_offset,
                });
                ordinal += 1;

                if self.peek_text() == "," { self.position += 1; continue; }
                self.expect(";")?;
                break;
            }
        }
        self.expect("}")?;
        let align = max_align.max(1);
        let size = if is_union { align_up(offset, align) } else { align_up(offset, align) };
        self.depth -= 1;
        Ok(TypeDef {
            name: name.to_owned(),
            kind: if is_union { Kind::Union } else { Kind::Struct },
            size: Some(size),
            align: Some(align),
            packing_enabled: false,
            fields,
            members: Vec::new(),
            referenced_type: None,
            function_definition: None,
        })
    }

    fn parse_enum_body(&mut self, name: &str) -> Result<TypeDef, String> {
        self.expect("{")?;
        let mut members = Vec::new();
        let mut next_value: i64 = 0;
        while self.peek_text() != "}" {
            if !is_identifier(self.peek_text()) { return Err(format!("Expected an enum constant, found {:?}", self.peek_text())); }
            let member_name = self.next().unwrap().text.clone();
            if self.peek_text() == "=" {
                self.position += 1;
                let value = parse_signed(self.peek_text()).ok_or_else(|| format!("Enum value must be an integer, found {:?}", self.peek_text()))?;
                self.position += 1;
                next_value = value;
            }
            members.push((member_name, next_value.to_string()));
            next_value += 1;
            if self.peek_text() == "," { self.position += 1; }
        }
        self.expect("}")?;
        Ok(TypeDef {
            name: name.to_owned(),
            kind: Kind::Enum,
            size: Some(4),
            align: Some(4),
            packing_enabled: false,
            fields: Vec::new(),
            members,
            referenced_type: None,
            function_definition: None,
        })
    }

    fn skip_parameter_list(&mut self) -> Result<(), String> {
        self.expect("(")?;
        let mut depth = 1u64;
        while depth > 0 {
            match self.next() {
                Some(token) if token.text == "(" => depth += 1,
                Some(token) if token.text == ")" => depth -= 1,
                Some(_) => {}
                None => return Err("Unterminated parameter list".into()),
            }
        }
        Ok(())
    }

    fn parse_declaration(&mut self) -> Result<(), String> {
        if self.peek_text() == "typedef" {
            self.position += 1;
            self.parse_typedef()?;
        } else {
            let keyword = self.peek_text().to_owned();
            if keyword == "struct" || keyword == "union" || keyword == "enum" {
                self.position += 1;
                let tag = if is_identifier(self.peek_text()) { self.next().unwrap().text.clone() } else { return Err(format!("{keyword} definition requires a tag")); };
                let def = self.parse_aggregate_body(&tag, &keyword)?;
                let id = format!("/rea_caller_defined/{tag}");
                self.env.insert(&id, def.size, def.align.unwrap_or(1));
                PENDING.with(|p| p.borrow_mut().push(def));
                self.expect(";")?;
            } else {
                return Err(format!("Only struct, union, enum and typedef declarations are supported; found {keyword:?}"));
            }
        }
        Ok(())
    }

    fn parse_typedef(&mut self) -> Result<(), String> {
        // typedef <base> [ * ... ] NAME [array] ;  OR  typedef <ret> (*NAME)(params);
        let keyword = self.peek_text().to_owned();
        let inline_aggregate = keyword == "struct" || keyword == "union" || keyword == "enum";
        let (base_id, base_size, base_align) = self.parse_base_type()?;
        self.eat_qualifiers();
        // function pointer typedef
        if self.peek_text() == "(" {
            self.expect("(")?;
            while self.peek_text() == "*" { self.position += 1; }
            let name = if is_identifier(self.peek_text()) { self.next().unwrap().text.clone() } else { return Err("Function-pointer typedef needs a name".into()); };
            self.expect(")")?;
            self.skip_parameter_list()?;
            self.expect(";")?;
            let id = format!("/rea_caller_defined/{name}");
            self.env.insert(&id, Some(self.env.abi.pointer), self.env.abi.pointer);
            PENDING.with(|p| p.borrow_mut().push(TypeDef {
                name,
                kind: Kind::Typedef,
                size: Some(self.env.abi.pointer),
                align: Some(self.env.abi.pointer),
                packing_enabled: false,
                fields: Vec::new(),
                members: Vec::new(),
                referenced_type: Some(format!("{base_id} (*)()")),
                function_definition: Some(FnDef { return_type: base_id, params: Vec::new(), varargs: false, calling_convention: "default".into() }),
            }));
            return Ok(());
        }
        let mut pointer_depth = 0u64;
        while self.peek_text() == "*" { self.position += 1; self.eat_qualifiers(); pointer_depth += 1; }
        let name = if is_identifier(self.peek_text()) { self.next().unwrap().text.clone() } else { return Err("typedef needs a new type name".into()); };
        // optional array
        let mut array_count: Option<u64> = None;
        while self.peek_text() == "[" {
            self.expect("[")?;
            let count = parse_integer(self.peek_text()).ok_or_else(|| "typedef array length must be an integer".to_string())?;
            self.position += 1; self.expect("]")?;
            array_count = Some(array_count.unwrap_or(1).checked_mul(count).ok_or_else(|| "typedef array dimensions overflow a 64-bit size".to_string())?);
        }
        self.expect(";")?;
        let (mut type_id, mut size, mut align) = (base_id.clone(), base_size, base_align);
        if pointer_depth > 0 {
            for _ in 0..pointer_depth { type_id.push_str(" *"); }
            size = Some(self.env.abi.pointer); align = self.env.abi.pointer;
        }
        if let Some(count) = array_count { size = match size { Some(unit) => Some(unit.checked_mul(count).ok_or_else(|| "typedef array size overflows a 64-bit byte count".to_string())?), None => None }; }
        let id = format!("/rea_caller_defined/{name}");
        self.env.insert(&id, size, align);
        let _ = inline_aggregate;
        PENDING.with(|p| p.borrow_mut().push(TypeDef {
            name,
            kind: Kind::Typedef,
            size,
            align: Some(align),
            packing_enabled: false,
            fields: Vec::new(),
            members: Vec::new(),
            referenced_type: Some(type_id),
            function_definition: None,
        }));
        Ok(())
    }
}

thread_local! {
    static PENDING: std::cell::RefCell<Vec<TypeDef>> = std::cell::RefCell::new(Vec::new());
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() { Some(c) if c.is_alphabetic() || c == '_' => {} _ => return false }
    chars.all(|c| c.is_alphanumeric() || c == '_') &&
        !matches!(text, "struct"|"union"|"enum"|"typedef"|"const"|"volatile"|"restrict")
}

fn parse_integer(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else { text.parse::<u64>().ok() }
}

fn parse_signed(text: &str) -> Option<i64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else { text.parse::<i64>().ok() }
}

fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 { return value; }
    (value + align - 1) / align * align
}

/// Parse all declarations in `source`. `existing` seeds already-known caller
/// type ids with their (size, align) so later declarations may reference them.
pub fn parse(source: &str, env: &mut Env) -> Result<Parsed, String> {
    PENDING.with(|p| p.borrow_mut().clear());
    let tokens = tokenize(source);
    let mut parser = Parser { tokens: &tokens, position: 0, env, dropped: Vec::new(), depth: 0 };
    while parser.peek().is_some() {
        if parser.peek_text() == ";" { parser.position += 1; continue; }
        parser.parse_declaration()?;
    }
    let dropped = std::mem::take(&mut parser.dropped);
    let types = PENDING.with(|p| std::mem::take(&mut *p.borrow_mut()));
    if types.is_empty() { return Err("No type declarations were found in the supplied C text".into()); }
    Ok(Parsed { types, dropped })
}
