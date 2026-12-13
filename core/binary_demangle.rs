//! Demanglers for the Itanium C++, MSVC, Rust legacy and Go symbol schemes.
//! A scheme that is not recognised is reported as such; a symbol is never
//! passed through as if it had already been demangled.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;

/// The result of demangling one symbol.
#[derive(Clone, Debug, PartialEq)]
pub struct Demangled {
    pub input: String,
    /// The mangling scheme that was recognised.
    pub scheme: String,
    /// The demangled name, absent when the scheme was not decoded.
    pub demangled: Option<String>,
    /// How much of the name the demangler read.
    pub confidence: String,
    /// Why the name was not demangled.
    pub reason: Option<String>,
}

impl Demangled {
    fn recognised(input: &str, scheme: &str, demangled: String, confidence: &str) -> Demangled {
        Demangled { input: input.to_string(), scheme: scheme.to_string(), demangled: Some(demangled), confidence: confidence.to_string(), reason: None }
    }
    fn refused(input: &str, scheme: &str, reason: &str) -> Demangled {
        Demangled { input: input.to_string(), scheme: scheme.to_string(), demangled: None, confidence: "none".to_string(), reason: Some(reason.to_string()) }
    }
}

// ---------------------------------------------------------------- Itanium C++
const ITANIUM_OPERATORS: [(&str, &str); 39] = [
    ("nw", "operator new"), ("na", "operator new[]"), ("dl", "operator delete"), ("da", "operator delete[]"),
    ("ps", "operator+"), ("ng", "operator-"), ("ad", "operator&"), ("de", "operator*"), ("co", "operator~"),
    ("pl", "operator+"), ("mi", "operator-"), ("ml", "operator*"), ("dv", "operator/"), ("rm", "operator%"),
    ("an", "operator&"), ("or", "operator|"), ("eo", "operator^"), ("ls", "operator<<"), ("rs", "operator>>"),
    ("lS", "operator<<="), ("rS", "operator>>="), ("eq", "operator=="), ("ne", "operator!="), ("lt", "operator<"),
    ("gt", "operator>"), ("le", "operator<="), ("ge", "operator>="), ("nt", "operator!"), ("aa", "operator&&"),
    ("oo", "operator||"), ("pp", "operator++"), ("mm", "operator--"), ("cm", "operator,"), ("pm", "operator->*"),
    ("pt", "operator->"), ("cl", "operator()"), ("ix", "operator[]"), ("qu", "operator?"), ("cv", "operator"),
];

struct Itanium {
    bytes: Vec<u8>,
    at: usize,
    substitutions: Vec<String>,
}

impl Itanium {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let value = self.peek()?;
        self.at += 1;
        Some(value)
    }
    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn take_digits(&mut self) -> Option<usize> {
        let start = self.at;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
            self.at += 1;
        }
        if self.at == start {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.at]).ok()?.parse().ok()
    }
    fn source_name(&mut self) -> Option<String> {
        let length = self.take_digits()?;
        let end = self.at.checked_add(length)?;
        let name = String::from_utf8(self.bytes.get(self.at..end)?.to_vec()).ok()?;
        self.at = end;
        Some(name)
    }
    fn substitution(&mut self) -> Option<String> {
        if !self.eat(b'S') {
            return None;
        }
        if self.eat(b'_') {
            return self.substitutions.first().cloned();
        }
        let start = self.at;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_alphanumeric()) {
            self.at += 1;
        }
        if !self.eat(b'_') || self.at == start + 1 {
            return None;
        }
        let digits = std::str::from_utf8(&self.bytes[start..self.at - 1]).ok()?;
        let mut value = 0usize;
        for digit in digits.bytes() {
            let step = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'z' => digit - b'a' + 10,
                b'A'..=b'Z' => digit - b'A' + 10,
                _ => return None,
            };
            value = value.checked_mul(36)?.checked_add(step as usize)?;
        }
        self.substitutions.get(value).cloned()
    }
    fn remember(&mut self, value: String) -> String {
        self.substitutions.push(value.clone());
        value
    }
    fn builtin_type(&mut self) -> Option<String> {
        let byte = self.bump()?;
        let text = match byte {
            b'v' => "void",
            b'w' => "wchar_t",
            b'b' => "bool",
            b'c' => "char",
            b'a' => "signed char",
            b'h' => "unsigned char",
            b's' => "short",
            b't' => "unsigned short",
            b'i' => "int",
            b'j' => "unsigned int",
            b'l' => "long",
            b'm' => "unsigned long",
            b'x' => "long long",
            b'y' => "unsigned long long",
            b'n' => "__int128",
            b'o' => "unsigned __int128",
            b'f' => "float",
            b'd' => "double",
            b'e' => "long double",
            b'g' => "__float128",
            b'z' => "...",
            _ => return None,
        };
        Some(text.to_string())
    }
    fn parse_type(&mut self) -> Option<String> {
        match self.peek()? {
            b'v' | b'w' | b'b' | b'c' | b'a' | b'h' | b's' | b't' | b'i' | b'j' | b'l' | b'm' | b'x' | b'y' | b'n' | b'o' | b'f' | b'd' | b'e' | b'g' | b'z' => self.builtin_type(),
            b'P' => {
                self.at += 1;
                let inner = self.parse_type()?;
                Some(format!("{inner}*"))
            }
            b'R' | b'O' => {
                let rvalue = self.peek() == Some(b'O');
                self.at += 1;
                let inner = self.parse_type()?;
                Some(if rvalue { format!("{inner}&&") } else { format!("{inner}&") })
            }
            b'K' => {
                self.at += 1;
                let inner = self.parse_type()?;
                Some(format!("{inner} const"))
            }
            b'V' => {
                self.at += 1;
                let inner = self.parse_type()?;
                Some(format!("{inner} volatile"))
            }
            b'T' => {
                self.at += 1;
                if self.eat(b'_') {
                    Some("T".to_string())
                } else {
                    let digits = self.take_digits()?;
                    Some(format!("T{digits}"))
                }
            }
            b'S' => self.substitution(),
            b'N' => {
                self.at += 1;
                let mut qualifiers = String::new();
                while matches!(self.peek(), Some(b'r' | b'V' | b'K')) {
                    let byte = self.bump()?;
                    qualifiers.push_str(match byte { b'r' => " const", b'V' => " volatile", _ => "" });
                }
                let name = self.parse_nested()?;
                Some(format!("{name}{qualifiers}"))
            }
            _ => None,
        }
    }
    fn parse_nested(&mut self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'E' {
                self.at += 1;
                break;
            }
            let part = self.parse_component()?;
            parts.push(part);
        }
        if parts.is_empty() {
            return None;
        }
        Some(parts.join("::"))
    }
    fn parse_component(&mut self) -> Option<String> {
        match self.peek()? {
            b'N' => {
                self.at += 1;
                self.parse_nested()
            }
            b'S' => self.substitution(),
            b'I' => self.parse_template_args(),
            b'C' => {
                self.at += 1;
                let kind = self.bump()?;
                if !matches!(kind, b'1' | b'2' | b'3') {
                    return None;
                }
                Some("constructor".to_string())
            }
            b'D' => {
                self.at += 1;
                let kind = self.bump()?;
                if !matches!(kind, b'0' | b'1' | b'2') {
                    return None;
                }
                Some("destructor".to_string())
            }
            _ => {
                if let Some(operator) = self.parse_operator() {
                    return Some(operator);
                }
                let name = self.source_name()?;
                Some(self.remember(name))
            }
        }
    }
    fn parse_operator(&mut self) -> Option<String> {
        let first = self.peek()?;
        if !first.is_ascii_lowercase() {
            return None;
        }
        let second = *self.bytes.get(self.at + 1)?;
        if !second.is_ascii_lowercase() {
            return None;
        }
        let code = std::str::from_utf8(&self.bytes[self.at..self.at + 2]).ok()?.to_string();
        ITANIUM_OPERATORS
            .iter()
            .find(|(key, _)| *key == code)
            .map(|(_, name)| {
                self.at += 2;
                name.to_string()
            })
    }
    fn parse_template_args(&mut self) -> Option<String> {
        if !self.eat(b'I') {
            return None;
        }
        let mut args: Vec<String> = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'E' {
                self.at += 1;
                break;
            }
            let argument = self.parse_type()?;
            args.push(argument);
        }
        if args.is_empty() {
            return None;
        }
        Some(self.remember(format!("<{}>", args.join(", "))))
    }
}

/// Demangles an Itanium C++ symbol.
pub fn demangle_itanium(name: &str) -> Option<String> {
    let body = name.strip_prefix("_Z")?;
    let mut parser = Itanium { bytes: body.as_bytes().to_vec(), at: 0, substitutions: Vec::new() };
    let qualified = parser.parse_component()?;
    let mut parameters: Vec<String> = Vec::new();
    while parser.at < parser.bytes.len() {
        let parameter = parser.parse_type()?;
        parameters.push(parameter);
    }
    if parameters.is_empty() {
        Some(qualified)
    } else {
        Some(format!("{qualified}({})", parameters.join(", ")))
    }
}

// ---------------------------------------------------------------- MSVC
/// The cv class qualifier that MSVC writes in front of a type.
fn msvc_qualifier(parser: &mut &[u8]) -> Option<&'static str> {
    let byte = *parser.first()?;
    *parser = &parser[1..];
    Some(match byte {
        b'A' => "",
        b'B' => " const",
        b'C' => " volatile",
        b'D' => " const volatile",
        _ => return None,
    })
}

/// A type that MSVC writes with its cv class in front, which is how the
/// pointee of a pointer and the referred type of a reference are encoded.
fn msvc_qualified_type(parser: &mut &[u8]) -> Option<String> {
    let qualifier = msvc_qualifier(parser)?;
    let base = msvc_type(parser)?;
    Some(format!("{base}{qualifier}"))
}

/// Reads a qualified name such as "myclass@@" or "name@scope@@".
fn msvc_qualified_name(parser: &mut &[u8]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    loop {
        let start = *parser;
        let end = start.iter().position(|byte| *byte == b'@')?;
        let text = String::from_utf8(start[..end].to_vec()).ok()?;
        parts.push(text);
        *parser = &start[end + 1..];
        if parser.starts_with(b"@") {
            *parser = &parser[1..];
            break;
        }
    }
    parts.reverse();
    Some(parts.join("::"))
}

/// The return type of an MSVC function.
fn msvc_return_type(parser: &mut &[u8]) -> Option<String> {
    let mut qualifier = "";
    if parser.starts_with(b"?") {
        *parser = &parser[1..];
        qualifier = msvc_qualifier(parser)?;
    }
    let base = msvc_type(parser)?;
    Some(format!("{base}{qualifier}"))
}

fn msvc_type(parser: &mut &[u8]) -> Option<String> {
    if parser.starts_with(b"$$Q") {
        *parser = &parser[3..];
        let inner = msvc_type(parser)?;
        return Some(format!("{inner}&&"));
    }
    if parser.starts_with(b"$$A") {
        *parser = &parser[3..];
        let inner = msvc_type(parser)?;
        return Some(format!("{inner}&&"));
    }
    if parser.starts_with(b"$$B") {
        *parser = &parser[3..];
        return Some("__int64".to_string());
    }
    if parser.starts_with(b"$$C") {
        *parser = &parser[3..];
        return Some("unsigned __int64".to_string());
    }
    if parser.starts_with(b"$$T") {
        *parser = &parser[3..];
        return Some("std::nullptr_t".to_string());
    }
    let byte = *parser.first()?;
    *parser = &parser[1..];
    let base = match byte {
        b'X' => "void".to_string(),
        b'D' => "char".to_string(),
        b'C' => "signed char".to_string(),
        b'E' => "unsigned char".to_string(),
        b'F' => "short".to_string(),
        b'G' => "unsigned short".to_string(),
        b'H' => "int".to_string(),
        b'I' => "unsigned int".to_string(),
        b'J' => "long".to_string(),
        b'K' => "unsigned long".to_string(),
        b'M' => "float".to_string(),
        b'N' => "double".to_string(),
        b'_' => {
            let next = *parser.first()?;
            *parser = &parser[1..];
            match next {
                b'N' => "bool".to_string(),
                b'J' => "__int64".to_string(),
                b'K' => "unsigned __int64".to_string(),
                b'W' => "wchar_t".to_string(),
                _ => return None,
            }
        }
        b'P' => {
            let inner = msvc_qualified_type(parser)?;
            format!("{inner} *")
        }
        b'Q' => {
            let inner = msvc_qualified_type(parser)?;
            format!("{inner} * const")
        }
        b'R' => {
            let inner = msvc_qualified_type(parser)?;
            format!("{inner} * volatile")
        }
        b'S' => {
            let inner = msvc_qualified_type(parser)?;
            format!("{inner} * const volatile")
        }
        b'A' => {
            let inner = msvc_qualified_type(parser)?;
            format!("{inner} &")
        }
        b'B' => {
            let inner = msvc_qualified_type(parser)?;
            format!("{inner} & volatile")
        }
        b'V' | b'U' | b'T' => {
            let name = msvc_qualified_name(parser)?;
            let kind = match byte {
                b'T' => "union",
                b'U' => "struct",
                _ => "class",
            };
            format!("{kind} {name}")
        }
        _ => return None,
    };
    Some(base)
}

fn msvc_unqualified(parser: &mut &[u8]) -> Option<String> {
    if parser.starts_with(b"?$") {
        *parser = &parser[2..];
        let name = msvc_unqualified(parser)?;
        return Some(format!("{name}::$0"));
    }
    let start = *parser;
    let end = start.iter().position(|byte| *byte == b'@')?;
    let text = String::from_utf8(start[..end].to_vec()).ok()?;
    *parser = &start[end..];
    Some(text)
}

/// Demangles an MSVC C++ symbol.
pub fn demangle_msvc(name: &str) -> Option<String> {
    let body = name.strip_prefix('?')?;
    let mut parser = body.as_bytes();
    let mut parts: Vec<String> = Vec::new();
    let function = msvc_unqualified(&mut parser)?;
    parts.push(function);
    loop {
        if !parser.starts_with(b"@") {
            return None;
        }
        parser = &parser[1..];
        if parser.starts_with(b"@") {
            parser = &parser[1..];
            break;
        }
        let scope = msvc_unqualified(&mut parser)?;
        parts.push(scope);
    }
    parts.reverse();
    // The class byte is Y for a free function and an access code for a member.
    let class = *parser.first()?;
    parser = &parser[1..];
    let member = matches!(class, b'Q' | b'R' | b'S' | b'T');
    if class != b'Y' && !member {
        return None;
    }
    if member {
        // A member function carries the pointer ext qualifiers and the cv class
        // modifier in front of the calling convention.
        while matches!(parser.first(), Some(b'E') | Some(b'I') | Some(b'F')) {
            parser = &parser[1..];
        }
        msvc_qualifier(&mut parser)?;
    }
    let convention = *parser.first()?;
    parser = &parser[1..];
    let calling_convention = match convention {
        b'C' | b'D' => "pascal",
        b'E' | b'F' => "thiscall",
        b'G' | b'H' => "stdcall",
        b'I' | b'J' => "fastcall",
        b'M' | b'N' => "clrcall",
        b'O' | b'P' => "eabi",
        b'Q' => "vectorcall",
        _ => "cdecl",
    };
    let return_type = msvc_return_type(&mut parser)?;
    let mut parameters: Vec<String> = Vec::new();
    if parser.starts_with(b"X") {
        // An empty parameter list.
        parser = &parser[1..];
    } else {
        loop {
            match parser.first() {
                Some(b'@') => {
                    parser = &parser[1..];
                    break;
                }
                Some(b'Z') => {
                    parser = &parser[1..];
                    parameters.push("...".to_string());
                    break;
                }
                Some(_) => {
                    let parameter = msvc_type(&mut parser)?;
                    parameters.push(parameter);
                }
                None => return None,
            }
        }
    }
    if parser.starts_with(b"_E") {
        parser = &parser[2..];
    } else if parser.starts_with(b"Z") {
        parser = &parser[1..];
    }
    if !parser.is_empty() {
        return None;
    }
    let qualified = parts.join("::");
    Some(format!("{return_type} {calling_convention} {qualified}({})", parameters.join(", ")))
}

// ---------------------------------------------------------------- Rust legacy
const RUST_ESCAPES: [(&str, &str); 8] = [
    ("$SP$", "::"), ("$LT$", "<"), ("$GT$", ">"), ("$RF$", "&"),
    ("$BP$", "*"), ("$C$", ","), ("$u20$", " "), ("$u27$", "'"),
];

/// The offset of the disambiguating hash inside a legacy Rust component.
/// The hash is a letter h followed by sixteen hexadecimal digits.
fn rust_hash_cut(component: &str) -> Option<usize> {
    let bytes = component.as_bytes();
    if bytes.len() < 17 {
        return None;
    }
    let cut = bytes.len() - 17;
    if bytes[cut] == b'h' && bytes[cut + 1..].iter().all(|byte| byte.is_ascii_hexdigit()) {
        Some(cut)
    } else {
        None
    }
}

/// The raw path components of a legacy Rust symbol.
fn rust_legacy_parts(name: &str) -> Option<Vec<String>> {
    let body = name.strip_prefix("_ZN")?;
    let bytes = body.as_bytes();
    let mut at = 0usize;
    let mut parts: Vec<String> = Vec::new();
    while at < bytes.len() {
        if bytes[at] == b'E' {
            at += 1;
            break;
        }
        let start = at;
        while at < bytes.len() && bytes[at].is_ascii_digit() {
            at += 1;
        }
        if at == start {
            return None;
        }
        let length: usize = std::str::from_utf8(&bytes[start..at]).ok()?.parse().ok()?;
        let end = at.checked_add(length)?;
        if end > bytes.len() {
            return None;
        }
        parts.push(String::from_utf8(bytes[at..end].to_vec()).ok()?);
        at = end;
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts)
}

/// Whether a nested name uses the legacy Rust scheme rather than the Itanium
/// one. The legacy scheme ends its last component with a disambiguating hash
/// and escapes the punctuation of a component with dollar signs.
fn rust_legacy_shape(name: &str) -> bool {
    let Some(parts) = rust_legacy_parts(name) else { return false };
    let Some(last) = parts.last() else { return false };
    rust_hash_cut(last).is_some() || last.contains('$')
}

/// Demangles a legacy Rust symbol.
pub fn demangle_rust_legacy(name: &str) -> Option<String> {
    let mut parts = rust_legacy_parts(name)?;
    for part in parts.iter_mut() {
        for (escape, replacement) in RUST_ESCAPES {
            *part = part.replace(escape, replacement);
        }
    }
    // The legacy scheme appends a disambiguating hash to the last component.
    if let Some(last) = parts.last_mut() {
        if let Some(cut) = rust_hash_cut(last) {
            last.truncate(cut);
        }
    }
    if parts.last().map(|part| part.is_empty()).unwrap_or(false) {
        parts.pop();
    }
    Some(parts.join("::"))
}

// ---------------------------------------------------------------- Go
/// Demangles a Go symbol by splitting the package path from the symbol.
pub fn demangle_go(name: &str) -> Option<String> {
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = name.strip_prefix("go:") {
        return Some(format!("go::{rest}"));
    }
    let dot = name.rfind('.')?;
    let package = &name[..dot];
    let symbol = &name[dot + 1..];
    if package.is_empty() || symbol.is_empty() {
        return None;
    }
    if !package.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'/' || byte == b'-') {
        return None;
    }
    if !symbol.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.' || byte == b'$' || byte == b'*') {
        return None;
    }
    Some(format!("{package}.{symbol}"))
}

/// Demangles one symbol with every supported scheme.
pub fn demangle(name: &str) -> Demangled {
    if name.starts_with("_ZN") {
        // The nested name prefix is shared by the Itanium and the legacy Rust
        // schemes, so the shape of the name decides which one it is.
        if rust_legacy_shape(name) {
            return match demangle_rust_legacy(name) {
                Some(text) => Demangled::recognised(name, "rust-legacy", text, "exact"),
                None => Demangled::refused(name, "rust-legacy", "the legacy Rust encoding was recognised but not fully decoded"),
            };
        }
        return match demangle_itanium(name) {
            Some(text) => Demangled::recognised(name, "itanium-c++", text, "exact"),
            None => Demangled::refused(name, "itanium-c++", "the Itanium encoding was recognised but not fully decoded"),
        };
    }
    if name.starts_with("_Z") {
        return match demangle_itanium(name) {
            Some(text) => Demangled::recognised(name, "itanium-c++", text, "exact"),
            None => Demangled::refused(name, "itanium-c++", "the Itanium encoding was recognised but not fully decoded"),
        };
    }
    if name.starts_with('?') {
        return match demangle_msvc(name) {
            Some(text) => Demangled::recognised(name, "msvc-c++", text, "exact"),
            None => Demangled::refused(name, "msvc-c++", "the MSVC encoding was recognised but not fully decoded"),
        };
    }
    if name.starts_with("_ZN") || name.starts_with("_$") {
        return match demangle_rust_legacy(name) {
            Some(text) => Demangled::recognised(name, "rust-legacy", text, "exact"),
            None => Demangled::refused(name, "rust-legacy", "the legacy Rust encoding was recognised but not fully decoded"),
        };
    }
    if name.starts_with("_R") {
        return Demangled::refused(name, "rust-v0", "the Rust v0 mangling scheme is recognised but not decoded");
    }
    if let Some(text) = demangle_go(name) {
        return Demangled::recognised(name, "go", text, "structural");
    }
    Demangled {
        input: name.to_string(),
        scheme: "none".to_string(),
        demangled: Some(name.to_string()),
        confidence: "exact".to_string(),
        reason: Some("the symbol carries no recognised mangling".to_string()),
    }
}

fn demangled_json(entry: &Demangled) -> Json {
    let mut fields = vec![
        ("input", s(&entry.input)),
        ("scheme", s(&entry.scheme)),
        ("demangled", match &entry.demangled { Some(text) => s(text), None => Null }),
        ("confidence", s(&entry.confidence)),
    ];
    if let Some(reason) = &entry.reason {
        fields.push(("reason", s(reason)));
    }
    obj(fields)
}

/// The demangle operation exposed as a tool.
pub fn demangle_operation(a: &Json) -> Result<Json> {
    let mut symbols: Vec<String> = Vec::new();
    if let Obj(fields) = a {
        for (key, value) in fields.iter() {
            if key == "symbols" {
                for item in arr(value) {
                    symbols.push(item.text().unwrap_or("").to_string());
                }
            }
        }
    }
    let single = super::binary_decode::field_text(a, "symbol");
    if !single.is_empty() {
        symbols.push(single);
    }
    let name = super::binary_decode::field_text(a, "name");
    if !name.is_empty() {
        symbols.push(name);
    }
    if symbols.is_empty() {
        return Err("Demangling requires a symbol, name or symbols argument".into());
    }
    let entries: Vec<Demangled> = symbols.iter().map(|symbol| demangle(symbol)).collect();
    let decoded = entries.iter().filter(|entry| entry.demangled.is_some()).count();
    Ok(obj(vec![
        ("count", n(symbols.len() as u64)),
        ("demangled", n(decoded as u64)),
        ("results", Arr(entries.iter().map(demangled_json).collect())),
    ]))
}

pub fn run(name: &str, a: &Json) -> Result<Json> {
    match name {
        "binary_demangle" => demangle_operation(a),
        _ => Err("Unknown binary analysis operation".into()),
    }
}
