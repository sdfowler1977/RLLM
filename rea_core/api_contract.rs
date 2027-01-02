//! Local API contract names.
//! OpenAPI JSON yields declared path names and schema type names.
//! GraphQL SDL yields declared type names.
//! The caller supplies the document text. No API is called.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::BTreeSet;

const MAX_BYTES: usize = 1024 * 1024;
const MAX_NAMES: usize = 4096;
const MAX_DEPTH: usize = 64;

/// List declared OpenAPI path or schema type names, or GraphQL SDL type names.
///
/// `document` is OpenAPI JSON or a short GraphQL SDL string already in memory.
/// No file is fetched and no API is called.
pub fn api_contract(document: &str) -> String {
    match declared(document) {
        Ok(text) => text,
        Err(reason) => format!("API contract refused: {reason}. The API was not called."),
    }
}

fn declared(document: &str) -> Result<String, String> {
    let document = document.strip_prefix('\u{feff}').unwrap_or(document);
    let text = document.trim();
    if text.is_empty() {
        return Err("empty document".into());
    }
    if text.len() > MAX_BYTES {
        return Err(format!("document exceeds {MAX_BYTES} byte bound"));
    }
    if text.starts_with('{') || text.starts_with('[') {
        let value = parse_json(text)?;
        let (paths, types) = openapi_names(&value)?;
        Ok(render_openapi(&paths, &types))
    } else {
        Ok(render_types(&graphql_types(text)?))
    }
}

fn names_text(names: &[String]) -> String {
    if names.is_empty() {
        "(none)".to_string()
    } else {
        names.join(", ")
    }
}

fn render_openapi(paths: &[String], types: &[String]) -> String {
    let body = if types.is_empty() {
        format!("paths {}", names_text(paths))
    } else if paths.is_empty() {
        format!("types {}", names_text(types))
    } else {
        format!("paths {}; types {}", names_text(paths), names_text(types))
    };
    format!("API contract {body}. The API was not called.")
}

fn render_types(types: &[String]) -> String {
    format!(
        "API contract types {}. The API was not called.",
        names_text(types)
    )
}

fn push_new(names: &mut Vec<String>, name: &str) -> Result<(), String> {
    if names.len() == MAX_NAMES {
        return Err(format!("declared name count exceeds {MAX_NAMES}"));
    }
    names.push(name.to_string());
    Ok(())
}

fn push_type(names: &mut Vec<String>, name: &str) -> Result<(), String> {
    if names.iter().any(|existing| existing == name) {
        return Ok(());
    }
    push_new(names, name)
}

enum Value {
    Scalar,
    Object(Vec<(String, Value)>),
}

fn object_items<'a>(value: &'a Value, what: &str) -> Result<&'a [(String, Value)], String> {
    match value {
        Value::Object(items) => Ok(items),
        _ => Err(format!("{what} must be an object")),
    }
}

fn openapi_names(value: &Value) -> Result<(Vec<String>, Vec<String>), String> {
    let Value::Object(root) = value else {
        return Err("expected OpenAPI JSON object".into());
    };
    let mut paths = Vec::new();
    let mut types = Vec::new();
    for (key, child) in root {
        if key == "paths" {
            for (path, _) in object_items(child, "OpenAPI paths")? {
                push_new(&mut paths, path)?;
            }
        } else if key == "definitions" {
            for (type_name, _) in object_items(child, "OpenAPI definitions")? {
                push_type(&mut types, type_name)?;
            }
        } else if key == "components" {
            let components = object_items(child, "OpenAPI components")?;
            if let Some((_, schemas)) = components.iter().find(|(name, _)| name == "schemas") {
                for (type_name, _) in object_items(schemas, "OpenAPI schemas")? {
                    push_type(&mut types, type_name)?;
                }
            }
        }
    }
    Ok((paths, types))
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

fn parse_json(text: &str) -> Result<Value, String> {
    let mut parser = Parser {
        b: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    let value = parser.value()?;
    parser.skip_ws();
    if parser.i != parser.b.len() {
        return Err("trailing JSON".into());
    }
    if !matches!(value, Value::Object(_)) {
        return Err("expected OpenAPI JSON object".into());
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err("unexpected end of JSON".into());
        }
        if self.b[self.i] == c {
            self.i += 1;
            return Ok(());
        }
        Err(match c {
            b'"' => "expected quoted text".into(),
            b':' => "expected colon".into(),
            b',' => "expected comma".into(),
            b'{' => "expected object".into(),
            b'}' => "expected object end".into(),
            b'[' => "expected array".into(),
            b']' => "expected array end".into(),
            _ => "expected token".into(),
        })
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            Err(format!("JSON nesting exceeds {MAX_DEPTH}"))
        } else {
            Ok(())
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        match self.b.get(self.i).copied() {
            Some(b'{') => Ok(Value::Object(self.object()?)),
            Some(b'[') => {
                self.array()?;
                Ok(Value::Scalar)
            }
            Some(b'"') => {
                self.string()?;
                Ok(Value::Scalar)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Value::Scalar)
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Value::Scalar)
            }
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(Value::Scalar)
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Ok(Value::Scalar)
            }
            Some(_) => Err("expected JSON value".into()),
            None => Err("unexpected end of JSON".into()),
        }
    }

    fn object(&mut self) -> Result<Vec<(String, Value)>, String> {
        self.expect(b'{')?;
        self.enter()?;
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.eat(b'}') {
            self.depth -= 1;
            return Ok(items);
        }
        loop {
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate JSON key {key}"));
            }
            self.expect(b':')?;
            let child = self.value()?;
            items.push((key, child));
            self.skip_ws();
            if self.eat(b'}') {
                self.depth -= 1;
                return Ok(items);
            }
            self.expect(b',')?;
        }
    }

    fn array(&mut self) -> Result<(), String> {
        self.expect(b'[')?;
        self.enter()?;
        self.skip_ws();
        if self.eat(b']') {
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.value()?;
            self.skip_ws();
            if self.eat(b']') {
                self.depth -= 1;
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), String> {
        if self.i > self.b.len() {
            return Err("unexpected end of JSON".into());
        }
        let rest = &self.b[self.i..];
        if rest.len() < word.len() || &rest[..word.len()] != word {
            return Err("expected JSON value".into());
        }
        let after = rest.get(word.len()).copied();
        if matches!(after, Some(b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'_')) {
            return Err("expected JSON value".into());
        }
        self.i += word.len();
        Ok(())
    }

    fn number(&mut self) -> Result<(), String> {
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.i += 1;
                while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err("expected number".into()),
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            let mark = self.i;
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if self.i == mark {
                return Err("expected number".into());
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let mark = self.i;
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if self.i == mark {
                return Err("expected number".into());
            }
        }
        Ok(())
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = *self.b.get(self.i).ok_or("unterminated string")?;
            if c == b'"' {
                self.i += 1;
                return Ok(out);
            }
            if c == b'\\' {
                self.i += 1;
                self.escape(&mut out)?;
                continue;
            }
            if c < 0x20 {
                return Err("unescaped control character in string".into());
            }
            if c < 0x80 {
                out.push(c as char);
                self.i += 1;
                continue;
            }
            let width = match c {
                0xC0..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF7 => 4,
                _ => return Err("invalid UTF-8 in string".into()),
            };
            let end = self.i.checked_add(width).ok_or("invalid UTF-8 in string")?;
            if end > self.b.len() {
                return Err("invalid UTF-8 in string".into());
            }
            let text = std::str::from_utf8(&self.b[self.i..end])
                .map_err(|_| "invalid UTF-8 in string")?;
            out.push_str(text);
            self.i = end;
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), String> {
        let e = *self.b.get(self.i).ok_or("unterminated string")?;
        self.i += 1;
        match e {
            b'"' | b'\\' | b'/' => out.push(e as char),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => out.push(self.unicode_char()?),
            _ => return Err("invalid string escape".into()),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let end = self.i.checked_add(4).ok_or("short unicode escape")?;
        if end > self.b.len() {
            return Err("short unicode escape".into());
        }
        let bytes = &self.b[self.i..end];
        if !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid unicode escape".into());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid unicode escape")?;
        self.i = end;
        u32::from_str_radix(text, 16).map_err(|_| "invalid unicode escape".into())
    }

    fn unicode_char(&mut self) -> Result<char, String> {
        let unit = self.hex4()?;
        let cp = if (0xD800..=0xDBFF).contains(&unit) {
            let rest = &self.b[self.i..];
            if rest.len() < 2 || rest[0] != b'\\' || rest[1] != b'u' {
                return Err("invalid unicode surrogate".into());
            }
            self.i += 2;
            let low = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err("invalid unicode surrogate".into());
            }
            0x10000 + (((unit - 0xD800) << 10) | (low - 0xDC00))
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            return Err("invalid unicode surrogate".into());
        } else {
            unit
        };
        char::from_u32(cp).ok_or_else(|| "invalid unicode escape".into())
    }
}

struct Scan<'a> {
    s: &'a str,
    i: usize,
}

fn is_type_keyword(word: &str) -> bool {
    matches!(
        word,
        "type" | "interface" | "enum" | "union" | "input" | "scalar"
    )
}

fn graphql_types(src: &str) -> Result<Vec<String>, String> {
    let mut scan = Scan { s: src, i: 0 };
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    let mut depth = 0usize;
    let mut paren = 0usize;
    loop {
        scan.skip_ws();
        if scan.eof() {
            break;
        }
        let Some(c) = scan.peek_char() else {
            break;
        };
        if c == '"' {
            scan.skip_string()?;
            continue;
        }
        if c == '{' {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(format!("GraphQL nesting exceeds {MAX_DEPTH}"));
            }
            scan.bump()?;
            continue;
        }
        if c == '}' {
            if depth == 0 {
                return Err("unbalanced GraphQL delimiter".into());
            }
            depth -= 1;
            scan.bump()?;
            continue;
        }
        if c == '(' {
            paren += 1;
            if paren > MAX_DEPTH {
                return Err(format!("GraphQL nesting exceeds {MAX_DEPTH}"));
            }
            scan.bump()?;
            continue;
        }
        if c == ')' {
            if paren == 0 {
                return Err("unbalanced GraphQL delimiter".into());
            }
            paren -= 1;
            scan.bump()?;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let word = scan.ident()?;
            if depth == 0 && paren == 0 {
                record_definition(&mut scan, &mut names, &mut seen, word)?;
            }
            continue;
        }
        scan.bump()?;
    }
    if depth != 0 || paren != 0 {
        return Err("unbalanced GraphQL delimiter".into());
    }
    Ok(names)
}

fn record_definition(
    scan: &mut Scan<'_>,
    names: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
    word: String,
) -> Result<(), String> {
    let mut keyword = word;
    let mut extended = false;
    if keyword == "extend" {
        scan.skip_ws();
        let next_is_keyword = matches!(scan.peek_ident(), Some(next) if is_type_keyword(next));
        if scan.peek_ident().is_none() {
            return Err("GraphQL extend requires a type".into());
        }
        if next_is_keyword {
            keyword = scan.ident()?;
            extended = true;
        } else {
            return Ok(());
        }
    }
    if !is_type_keyword(&keyword) {
        return Ok(());
    }
    scan.skip_ws();
    if scan.peek_ident().is_none() {
        return Err(format!("GraphQL {keyword} requires a name"));
    }
    let name = scan.ident()?;
    if seen.contains(&name) {
        if extended {
            return Ok(());
        }
        return Err(format!("duplicate GraphQL type {name}"));
    }
    if names.len() == MAX_NAMES {
        return Err(format!("declared name count exceeds {MAX_NAMES}"));
    }
    seen.insert(name.clone());
    names.push(name);
    Ok(())
}

impl<'a> Scan<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn eof(&self) -> bool {
        self.i >= self.s.len()
    }

    fn peek_char(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Result<(), String> {
        let c = self.peek_char().ok_or("unexpected end")?;
        self.i += c.len_utf8();
        Ok(())
    }

    fn skip_ws(&mut self) {
        loop {
            let Some(c) = self.peek_char() else {
                return;
            };
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' {
                self.i += c.len_utf8();
                continue;
            }
            if c == '#' {
                while let Some(comment) = self.peek_char() {
                    self.i += comment.len_utf8();
                    if comment == '\n' {
                        break;
                    }
                }
                continue;
            }
            return;
        }
    }

    fn peek_ident(&self) -> Option<&'a str> {
        let rest = self.rest();
        let mut chars = rest.chars();
        let first = chars.next()?;
        if !(first.is_ascii_alphabetic() || first == '_') {
            return None;
        }
        let mut n = first.len_utf8();
        for c in chars {
            if c.is_ascii_alphanumeric() || c == '_' {
                n += c.len_utf8();
            } else {
                break;
            }
        }
        Some(&rest[..n])
    }

    fn ident(&mut self) -> Result<String, String> {
        let name = self.peek_ident().ok_or("expected name")?.to_string();
        self.i += name.len();
        Ok(name)
    }

    fn skip_string(&mut self) -> Result<(), String> {
        if self.rest().starts_with("\"\"\"") {
            self.i += 3;
            loop {
                let rest = self.rest();
                if rest.is_empty() {
                    return Err("unterminated block string".into());
                }
                if rest.starts_with("\\\"\"\"") {
                    self.i += 4;
                    continue;
                }
                if rest.starts_with("\"\"\"") {
                    self.i += 3;
                    return Ok(());
                }
                self.bump()?;
            }
        }
        if !self.rest().starts_with('"') {
            return Err("expected string".into());
        }
        self.i += 1;
        loop {
            let c = self.peek_char().ok_or("unterminated string")?;
            if c == '"' {
                self.i += 1;
                return Ok(());
            }
            if c == '\n' || c == '\r' {
                return Err("unterminated string".into());
            }
            if c == '\\' {
                self.i += 1;
                let e = self.peek_char().ok_or("unterminated string")?;
                match e {
                    '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' => self.i += e.len_utf8(),
                    'u' => {
                        self.i += 1;
                        let hex = self.rest();
                        if hex.len() < 4 || !hex.as_bytes()[..4].iter().all(|b| b.is_ascii_hexdigit())
                        {
                            return Err("invalid unicode escape".into());
                        }
                        self.i += 4;
                    }
                    _ => return Err("invalid string escape".into()),
                }
                continue;
            }
            self.i += c.len_utf8();
        }
    }
}
