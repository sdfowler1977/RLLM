//! inspect_cargo_manifest — a faithful port of the upstream Cargo manifest
//! inventory (src/domain/cargoManifest/parseCargoManifest.ts,
//! cargoManifest.ts and src/application/cargoManifest/CargoManifestService.ts).
//!
//! The manifest is read as TOML text by the in-module TOML-subset parser
//! below (table headers including arrays of tables, dotted keys, basic and
//! literal strings including their multi-line forms, integers, floats,
//! booleans, arrays and inline tables). The parsed tree then goes through
//! the same inventory pipeline as upstream: root and target dependency
//! tables, workspace dependency inheritance, package fields with
//! `workspace = true` inheritance, the legacy `default_features` semantics
//! by edition, feature tables, `[patch]`/`[replace]` partial-coverage
//! diagnostics, and the fixed limitations list.
//!
//! Declaration classification keeps registry, git, path and workspace
//! sources distinct; aliases keep the manifest key apart from the package
//! name; malformed declarations become explicit diagnostics instead of being
//! flattened. Identity fields carry the same canonical-digest construction
//! as upstream: `<prefix>_<sha256 of the canonical JSON of the facts>`.

use super::{flag, n_u64, obj, opt_i64, opt_text, require_text, s, strings, Out};
use crate::Json;
use crate::Json::{Arr, Null};

const CARGO_MANIFEST_MAX_FILE_BYTES: i64 = 32 * 1024 * 1024;
const CARGO_MANIFEST_FACT_BYTES: usize = 32 * 1024 * 1024;

const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
];

const LIMITATIONS: [&str; 6] = [
    "Only the supplied Cargo.toml is read; workspace member manifests and Cargo.lock are not.",
    "Declared requirements are inventoried as written and never resolved against a registry.",
    "Target conditions are recorded as declared and are not evaluated for this host.",
    "Dependency aliases keep the manifest key and the package name apart; neither is verified.",
    "A `workspace = true` declaration records inheritance without reading the parent workspace.",
    "`[patch]` and `[replace]` source overrides are not inventoried; their presence makes source coverage partial.",
];

// ---------------------------------------------------------------------------
// TOML subset parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Toml {
    Str(String),
    Num(f64),
    Bool(bool),
    Arr(Vec<Toml>),
    Table(Vec<(String, Toml)>),
}

struct TomlParser<'a> {
    text: &'a [u8],
    pos: usize,
}

fn is_bare_key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn parse_toml(text: &[u8]) -> Result<Toml, String> {
    let mut parser = TomlParser { text, pos: 0 };
    parser.document()
}

impl<'a> TomlParser<'a> {
    fn eof(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.pos).copied()
    }

    fn skip_comments_and_newlines(&mut self) {
        loop {
            match self.peek() {
                Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') => self.pos += 1,
                Some(b'#') => {
                    while !self.eof() && self.peek() != Some(b'\n') {
                        self.pos += 1;
                    }
                }
                _ => return,
            }
        }
    }

    fn skip_inline_space(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8, what: &str) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {what}"))
        }
    }

    fn key_segment(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => {
                self.pos += 1;
                self.basic_string_body()
            }
            Some(b'\'') => {
                self.pos += 1;
                self.literal_string()
            }
            Some(byte) if is_bare_key_char(byte) => {
                let start = self.pos;
                while matches!(self.peek(), Some(byte) if is_bare_key_char(byte)) {
                    self.pos += 1;
                }
                Ok(String::from_utf8_lossy(&self.text[start..self.pos]).into_owned())
            }
            _ => Err("expected a table or key name".into()),
        }
    }

    fn key_path(&mut self) -> Result<Vec<String>, String> {
        let mut path = vec![self.key_segment()?];
        loop {
            self.skip_inline_space();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                self.skip_inline_space();
                path.push(self.key_segment()?);
            } else {
                return Ok(path);
            }
        }
    }

    fn document(&mut self) -> Result<Toml, String> {
        let mut root: Vec<(String, Toml)> = Vec::new();
        let mut current: Vec<String> = Vec::new();
        let mut defined: Vec<String> = Vec::new();
        loop {
            self.skip_comments_and_newlines();
            if self.eof() {
                break;
            }
            if self.peek() == Some(b'[') {
                self.pos += 1;
                let array = self.peek() == Some(b'[');
                if array {
                    self.pos += 1;
                }
                let path = self.key_path()?;
                self.skip_inline_space();
                self.expect(b']', "']'")?;
                if array {
                    self.expect(b']', "']'")?;
                }
                let key = path.join("\u{1}");
                if defined.iter().any(|item| *item == key) {
                    return Err(format!("table {} is defined more than once", path.join(".")));
                }
                defined.push(key);
                ensure_table(&mut root, &path, array)?;
                current = path;
            } else {
                let path = self.key_path()?;
                self.skip_inline_space();
                self.expect(b'=', "'='")?;
                self.skip_inline_space();
                let value = self.value()?;
                assign(&mut root, &current, &path, value)?;
            }
        }
        Ok(Toml::Table(root))
    }

    fn basic_string_body(&mut self) -> Result<String, String> {
        // The cursor sits just past the opening quote.
        let mut out = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err("unterminated basic string".into());
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\n' => return Err("newline inside a single-line basic string".into()),
                b'\\' => {
                    self.pos += 1;
                    let Some(escape) = self.peek() else {
                        return Err("unterminated escape".into());
                    };
                    self.pos += 1;
                    match escape {
                        b'b' => out.push('\u{8}'),
                        b't' => out.push('\t'),
                        b'n' => out.push('\n'),
                        b'f' => out.push('\u{c}'),
                        b'r' => out.push('\r'),
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'u' | b'U' => {
                            let width = if escape == b'u' { 4 } else { 8 };
                            let end = self.pos + width;
                            if end > self.text.len() {
                                return Err("truncated unicode escape".into());
                            }
                            let digits =
                                std::str::from_utf8(&self.text[self.pos..end]).map_err(|_| "invalid unicode escape")?;
                            let code = u32::from_str_radix(digits, 16).map_err(|_| "invalid unicode escape")?;
                            self.pos = end;
                            out.push(char::from_u32(code).ok_or("invalid unicode escape")?);
                        }
                        other => return Err(format!("unknown escape \\{}", other as char)),
                    }
                }
                _ => {
                    let start = self.pos;
                    self.pos += 1;
                    while !self.eof() && self.peek().is_some_and(|byte| byte & 0xc0 == 0x80) {
                        self.pos += 1;
                    }
                    out.push_str(&String::from_utf8_lossy(&self.text[start..self.pos]));
                }
            }
        }
    }

    fn literal_string(&mut self) -> Result<String, String> {
        // The cursor sits just past the opening quote.
        let start = self.pos;
        loop {
            let Some(byte) = self.peek() else {
                return Err("unterminated literal string".into());
            };
            if byte == b'\'' {
                let raw = String::from_utf8_lossy(&self.text[start..self.pos]).into_owned();
                self.pos += 1;
                return Ok(raw);
            }
            if byte == b'\n' {
                return Err("newline inside a single-line literal string".into());
            }
            self.pos += 1;
        }
    }

    fn multiline_basic_string(&mut self) -> Result<String, String> {
        // The cursor sits just past the opening """ run.
        let mut out = String::new();
        // A newline immediately after the opening delimiter is trimmed.
        if self.peek() == Some(b'\r') {
            self.pos += 1;
        }
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        }
        loop {
            if self.eof() {
                return Err("unterminated multi-line basic string".into());
            }
            let byte = self.peek().unwrap();
            if byte == b'"' {
                let run_start = self.pos;
                while self.peek() == Some(b'"') {
                    self.pos += 1;
                }
                let run = self.pos - run_start;
                if run >= 3 {
                    out.push_str(&"\"".repeat(run - 3));
                    return Ok(out);
                }
                out.push_str(&"\"".repeat(run));
                continue;
            }
            if byte == b'\\' {
                self.pos += 1;
                let Some(escape) = self.peek() else {
                    return Err("unterminated escape".into());
                };
                if escape == b'\n' || escape == b'\r' {
                    // Line-ending backslash: trim the newline and all
                    // following whitespace up to the next non-whitespace.
                    self.pos += 1;
                    loop {
                        match self.peek() {
                            Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') => self.pos += 1,
                            _ => break,
                        }
                    }
                    continue;
                }
                if escape == b' ' || escape == b'\t' {
                    // Trailing-whitespace backslash trims spaces and tabs
                    // up to the newline only.
                    self.pos += 1;
                    while matches!(self.peek(), Some(b' ') | Some(b'\t')) {
                        self.pos += 1;
                    }
                    if matches!(self.peek(), Some(b'\r') | Some(b'\n')) {
                        continue;
                    }
                    return Err("invalid line-ending backslash".into());
                }
                self.pos += 1;
                match escape {
                    b'b' => out.push('\u{8}'),
                    b't' => out.push('\t'),
                    b'n' => out.push('\n'),
                    b'f' => out.push('\u{c}'),
                    b'r' => out.push('\r'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'u' | b'U' => {
                        let width = if escape == b'u' { 4 } else { 8 };
                        let end = self.pos + width;
                        if end > self.text.len() {
                            return Err("truncated unicode escape".into());
                        }
                        let digits =
                            std::str::from_utf8(&self.text[self.pos..end]).map_err(|_| "invalid unicode escape")?;
                        let code = u32::from_str_radix(digits, 16).map_err(|_| "invalid unicode escape")?;
                        self.pos = end;
                        out.push(char::from_u32(code).ok_or("invalid unicode escape")?);
                    }
                    other => return Err(format!("unknown escape \\{}", other as char)),
                }
                continue;
            }
            let start = self.pos;
            self.pos += 1;
            while !self.eof() && self.peek().is_some_and(|byte| byte & 0xc0 == 0x80) {
                self.pos += 1;
            }
            out.push_str(&String::from_utf8_lossy(&self.text[start..self.pos]));
        }
    }

    fn multiline_literal_string(&mut self) -> Result<String, String> {
        // The cursor sits just past the opening ''' run.
        let mut out = String::new();
        if self.peek() == Some(b'\r') {
            self.pos += 1;
        }
        if self.peek() == Some(b'\n') {
            self.pos += 1;
        }
        loop {
            if self.eof() {
                return Err("unterminated multi-line literal string".into());
            }
            let byte = self.peek().unwrap();
            if byte == b'\'' {
                let run_start = self.pos;
                while self.peek() == Some(b'\'') {
                    self.pos += 1;
                }
                let run = self.pos - run_start;
                if run >= 3 {
                    out.push_str(&"'".repeat(run - 3));
                    return Ok(out);
                }
                out.push_str(&"'".repeat(run));
                continue;
            }
            let start = self.pos;
            self.pos += 1;
            while !self.eof() && self.peek().is_some_and(|byte| byte & 0xc0 == 0x80) {
                self.pos += 1;
            }
            out.push_str(&String::from_utf8_lossy(&self.text[start..self.pos]));
        }
    }

    fn value(&mut self) -> Result<Toml, String> {
        match self.peek() {
            Some(b'"') => {
                self.pos += 1;
                if self.peek() == Some(b'"') {
                    self.pos += 1;
                    if self.peek() == Some(b'"') {
                        self.pos += 1;
                        Ok(Toml::Str(self.multiline_basic_string()?))
                    } else {
                        Ok(Toml::Str(self.basic_string_body()?))
                    }
                } else {
                    Ok(Toml::Str(self.basic_string_body()?))
                }
            }
            Some(b'\'') => {
                self.pos += 1;
                if self.peek() == Some(b'\'') {
                    self.pos += 1;
                    if self.peek() == Some(b'\'') {
                        self.pos += 1;
                        Ok(Toml::Str(self.multiline_literal_string()?))
                    } else {
                        Ok(Toml::Str(self.literal_string()?))
                    }
                } else {
                    Ok(Toml::Str(self.literal_string()?))
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_comments_and_newlines();
                    if self.eof() {
                        return Err("unterminated array".into());
                    }
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(Toml::Arr(items));
                    }
                    items.push(self.value()?);
                    self.skip_comments_and_newlines();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Toml::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in array".into()),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut entries: Vec<(String, Toml)> = Vec::new();
                loop {
                    self.skip_comments_and_newlines();
                    if self.eof() {
                        return Err("unterminated inline table".into());
                    }
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(Toml::Table(entries));
                    }
                    let path = self.key_path()?;
                    self.skip_inline_space();
                    self.expect(b'=', "'='")?;
                    self.skip_inline_space();
                    let value = self.value()?;
                    assign_inline(&mut entries, &path, value)?;
                    self.skip_comments_and_newlines();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Toml::Table(entries));
                        }
                        _ => return Err("expected ',' or '}' in inline table".into()),
                    }
                }
            }
            Some(b't') => {
                self.expect_word(b"true")?;
                Ok(Toml::Bool(true))
            }
            Some(b'f') => {
                self.expect_word(b"false")?;
                Ok(Toml::Bool(false))
            }
            Some(byte)
                if byte.is_ascii_digit() || byte == b'+' || byte == b'-' || byte == b'i' || byte == b'n' =>
            {
                self.number()
            }
            _ => Err("expected a TOML value".into()),
        }
    }

    fn expect_word(&mut self, word: &[u8]) -> Result<(), String> {
        for expected in word {
            if self.peek() != Some(*expected) {
                return Err("expected a TOML value".into());
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Toml, String> {
        let start = self.pos;
        while !self.eof()
            && self.peek().is_some_and(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b'+' | b'-' | b'.' | b':')
            })
        {
            self.pos += 1;
        }
        let raw = &self.text[start..self.pos];
        let text = String::from_utf8_lossy(raw).into_owned();
        if text == "inf" || text == "+inf" {
            return Ok(Toml::Num(f64::INFINITY));
        }
        if text == "-inf" {
            return Ok(Toml::Num(f64::NEG_INFINITY));
        }
        if text == "nan" || text == "+nan" || text == "-nan" {
            return Ok(Toml::Num(f64::NAN));
        }
        let cleaned: String = text.chars().filter(|character| *character != '_').collect();
        if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
            let value =
                i64::from_str_radix(&cleaned[2..], 16).map_err(|_| format!("invalid integer {text}"))?;
            return Ok(Toml::Num(value as f64));
        }
        if cleaned.starts_with("0o") || cleaned.starts_with("0O") {
            let value =
                i64::from_str_radix(&cleaned[2..], 8).map_err(|_| format!("invalid integer {text}"))?;
            return Ok(Toml::Num(value as f64));
        }
        if cleaned.starts_with("0b") || cleaned.starts_with("0B") {
            let value =
                i64::from_str_radix(&cleaned[2..], 2).map_err(|_| format!("invalid integer {text}"))?;
            return Ok(Toml::Num(value as f64));
        }
        if cleaned.contains('.') || cleaned.contains('e') || cleaned.contains('E') {
            let value: f64 = cleaned.parse().map_err(|_| format!("invalid float {text}"))?;
            return Ok(Toml::Num(value));
        }
        let value: i64 = cleaned.parse().map_err(|_| format!("invalid number {text}"))?;
        Ok(Toml::Num(value as f64))
    }
}

fn assign_inline(entries: &mut Vec<(String, Toml)>, path: &[String], value: Toml) -> Result<(), String> {
    let (head, tail) = path.split_first().expect("non-empty key path");
    if tail.is_empty() {
        if entries.iter().any(|(name, _)| name == head) {
            return Err(format!("key {head} is defined more than once"));
        }
        entries.push((head.clone(), value));
        return Ok(());
    }
    let position = entries
        .iter()
        .position(|(name, _)| name == head)
        .ok_or_else(|| format!("key {head} is not defined"))?;
    let Toml::Table(nested) = &mut entries[position].1 else {
        return Err(format!("key {head} is not a table"));
    };
    assign_inline(nested, tail, value)
}

fn ensure_table(root: &mut Vec<(String, Toml)>, path: &[String], array: bool) -> Result<(), String> {
    let (head, tail) = path.split_first().expect("non-empty table path");
    if tail.is_empty() {
        if array {
            match entries_index(root, head) {
                Some(position) => match &mut root[position].1 {
                    Toml::Arr(items) => {
                        items.push(Toml::Table(Vec::new()));
                    }
                    other => {
                        return Err(format!("{head} is already defined as {}", kind_name(other)));
                    }
                },
                None => {
                    root.push((head.clone(), Toml::Arr(vec![Toml::Table(Vec::new())])));
                }
            }
        } else {
            match entries_index(root, head) {
                Some(position) => match &mut root[position].1 {
                    Toml::Table(_) => {}
                    other => {
                        return Err(format!("{head} is already defined as {}", kind_name(other)));
                    }
                },
                None => {
                    root.push((head.clone(), Toml::Table(Vec::new())));
                }
            }
        }
        return Ok(());
    }
    let position = match entries_index(root, head) {
        Some(position) => position,
        None => {
            root.push((head.clone(), Toml::Table(Vec::new())));
            root.len() - 1
        }
    };
    let Toml::Table(nested) = &mut root[position].1 else {
        return Err(format!("{head} is already defined as {}", kind_name(&root[position].1)));
    };
    ensure_table(nested, tail, array)
}

fn assign(root: &mut Vec<(String, Toml)>, current: &[String], path: &[String], value: Toml) -> Result<(), String> {
    let mut container = root;
    for segment in current {
        let position = match entries_index(container, segment) {
            Some(position) => position,
            None => {
                container.push((segment.clone(), Toml::Table(Vec::new())));
                container.len() - 1
            }
        };
        let Toml::Table(nested) = &mut container[position].1 else {
            return Err(format!("{segment} is already defined as a non-table"));
        };
        container = nested;
    }
    assign_inline(container, path, value)
}

fn entries_index(entries: &[(String, Toml)], name: &str) -> Option<usize> {
    entries.iter().position(|(key, _)| key == name)
}

fn kind_name(value: &Toml) -> &'static str {
    match value {
        Toml::Str(_) => "a string",
        Toml::Num(_) => "a number",
        Toml::Bool(_) => "a boolean",
        Toml::Arr(_) => "an array",
        Toml::Table(_) => "a table",
    }
}

// ---------------------------------------------------------------------------
// Canonical digests for identity fields
// ---------------------------------------------------------------------------

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\u0008"),
            '\u{c}' => out.push_str("\\u000c"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out
}

/// The canonical JSON text of an array of text facts: `["a","b"]` with the
/// same string escaping JavaScript `JSON.stringify` applies.
fn canonical_facts(facts: &[&str]) -> String {
    let mut out = String::from("[");
    for (index, fact) in facts.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(fact));
        out.push('"');
    }
    out.push(']');
    out
}

fn identity(prefix: &str, facts: &[&str]) -> String {
    format!("{prefix}_{}", crate::plist::sha256(canonical_facts(facts).as_bytes()))
}

fn pointer_part(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

// ---------------------------------------------------------------------------
// Credential-free URLs
// ---------------------------------------------------------------------------

/// Strip userinfo from a transport URL the way upstream `credentialFree`
/// does: when the value carries no `//` authority or no userinfo, the value
/// is returned unchanged.
fn credential_free(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && bytes[start] <= 0x20 {
        start += 1;
    }
    let mut cursor = start;
    if cursor < bytes.len() && bytes[cursor].is_ascii_alphabetic() {
        let scheme_start = cursor;
        cursor += 1;
        while cursor < bytes.len()
            && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'+' | b'.' | b'-'))
        {
            cursor += 1;
        }
        if cursor + 2 < bytes.len() && bytes[cursor] == b':' && bytes[cursor + 1] == b'/' && bytes[cursor + 2] == b'/' {
            cursor += 3;
        } else {
            cursor = scheme_start;
        }
    }
    if bytes.get(cursor) != Some(&b'/') || bytes.get(cursor + 1) != Some(&b'/') {
        return value.to_string();
    }
    let authority_start = cursor;
    let mut authority_end = authority_start;
    while authority_end < bytes.len() && !matches!(bytes[authority_end], b'/' | b'?' | b'#') {
        authority_end += 1;
    }
    let authority = &value[authority_start..authority_end];
    let stable = !authority.is_empty() && !authority.contains(['\t', '\n', '\r']);
    let Some(at) = authority.rfind('@') else {
        return value.to_string();
    };
    if stable {
        let cut = authority_start + at + 1;
        return format!("{}{}", &value[..authority_start], &value[cut..]);
    }
    // Ambiguous authority: strip tabs and newlines, then drop the userinfo.
    let stripped: String = value
        .chars()
        .filter(|character| !matches!(character, '\t' | '\n' | '\r'))
        .collect();
    credential_free(&stripped)
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

struct Artifact {
    path: String,
    sha256: String,
    bytes: usize,
}

struct PackageRecord {
    package_id: String,
    name: String,
    version: Option<String>,
    edition: Option<String>,
    rust_version: Option<String>,
}

struct DependencyTable {
    pointer: String,
    target: Option<String>,
    declared_by: &'static str,
    legacy_name: Option<&'static str>,
    entries: Vec<(String, Toml)>,
}

#[derive(Clone, Copy, PartialEq)]
enum LegacyStatus {
    Supported,
    Unsupported,
    Unknown,
}

#[derive(Clone)]
struct Classified {
    source: &'static str,
    source_detail: Option<String>,
    requirement: Option<String>,
    registry: Option<String>,
}

struct Inventory {
    packages: Vec<PackageRecord>,
    dependencies: Vec<Json>,
    features: Vec<Json>,
    diagnostics: Vec<Json>,
    package_legacy_status: LegacyStatus,
    budget: usize,
}

enum Fact<'a> {
    Text(&'a str),
    Strings(&'a [String]),
}

impl Inventory {
    fn new() -> Self {
        Self {
            packages: Vec::new(),
            dependencies: Vec::new(),
            features: Vec::new(),
            diagnostics: Vec::new(),
            package_legacy_status: LegacyStatus::Supported,
            budget: CARGO_MANIFEST_FACT_BYTES,
        }
    }

    fn expanded_bytes(&mut self, facts: &[Fact]) -> Result<(), String> {
        let mut bytes = 0usize;
        for fact in facts {
            bytes += match fact {
                Fact::Text(text) => text.chars().count() * 2,
                Fact::Strings(items) => items.iter().map(|item| item.chars().count() * 2).sum(),
            };
        }
        if bytes > self.budget {
            return Err(format!(
                "Cargo manifest declarations retain facts above the {CARGO_MANIFEST_FACT_BYTES}-byte retained-facts representation allowance; the last inventory step would add {bytes} bytes."
            ));
        }
        self.budget -= bytes;
        Ok(())
    }

    fn diagnostic(&mut self, sha: &str, code: &str, pointer: &str, message: &str) -> Result<(), String> {
        self.expanded_bytes(&[Fact::Text(message), Fact::Text(pointer)])?;
        let diagnostic_id = identity("cargo_diagnostic", &[sha, pointer, code]);
        self.diagnostics.push(obj(vec![
            ("diagnostic_id", s(&diagnostic_id)),
            ("source_pointer", s(pointer)),
            ("code", s(code)),
            ("message", s(message)),
        ]));
        Ok(())
    }

    fn dependency(
        &mut self,
        sha: &str,
        key: &str,
        value: &Toml,
        table: &DependencyTable,
        pointer: &str,
    ) -> Result<(), String> {
        let declared_by = table.declared_by;
        let target_text = table.target.as_deref().unwrap_or("");
        // A string declaration is `{ version: value }`; model it as a
        // synthetic table so classification sees one shape.
        let synthetic;
        let declaration: &Toml = match value {
            Toml::Str(text) => {
                synthetic = Toml::Table(vec![("version".to_string(), Toml::Str(text.clone()))]);
                &synthetic
            }
            other => other,
        };
        if !matches!(value, Toml::Str(_)) && !matches!(declaration, Toml::Table(_)) {
            // Neither a version requirement string nor a table.
            self.expanded_bytes(&[Fact::Text(key), Fact::Text(pointer), Fact::Text(target_text)])?;
            let dependency_id = identity("cargo_dependency", &[sha, pointer, key]);
            let dependency_key = identity("cargo_dependency_key", &[key, table.pointer.as_str()]);
            self.dependencies.push(obj(vec![
                ("dependency_id", s(&dependency_id)),
                ("dependency_key", s(&dependency_key)),
                ("name", s(key)),
                ("alias", Null),
                ("requirement", Null),
                ("source", s("unknown")),
                ("source_detail", Null),
                ("registry", Null),
                ("declared_by", s(declared_by)),
                ("optional", flag(false)),
                ("default_features", flag(true)),
                ("features", Arr(Vec::new())),
                ("target", match &table.target {
                    Some(text) => s(text),
                    None => Null,
                }),
                ("source_pointer", s(pointer)),
            ]));
            return self.diagnostic(
                sha,
                "invalid-dependency-declaration",
                pointer,
                &format!("Dependency \"{key}\" is neither a version requirement string nor a table."),
            );
        }
        let Some(classified) = classify_declaration(declaration) else {
            return self.diagnostic(
                sha,
                "invalid-dependency-declaration",
                pointer,
                &format!("Dependency \"{key}\" declares no version, path, git or workspace source."),
            );
        };
        let package_name = string_field(declaration, "package");
        let alias = package_name.as_ref().map(|_| key.to_string());
        let name = package_name.unwrap_or_else(|| key.to_string());
        let features: Vec<String> = string_array_field(declaration, "features").unwrap_or_default();
        let legacy_status = if declared_by == "package" {
            self.package_legacy_status
        } else {
            LegacyStatus::Supported
        };
        self.expanded_bytes(&[
            Fact::Text(pointer),
            Fact::Text(&name),
            Fact::Text(alias.as_deref().unwrap_or("")),
            Fact::Text(target_text),
            Fact::Text(classified.source_detail.as_deref().unwrap_or("")),
            Fact::Text(classified.registry.as_deref().unwrap_or("")),
            Fact::Text(classified.requirement.as_deref().unwrap_or("")),
            Fact::Strings(&features),
        ])?;
        let dependency_id = identity("cargo_dependency", &[sha, pointer, key]);
        let dependency_key = identity("cargo_dependency_key", &[key, table.pointer.as_str()]);
        let optional = matches!(declaration_field(declaration, "optional"), Some(Toml::Bool(true)));
        let default_features = default_features_value(declaration, classified.source, legacy_status);
        self.dependencies.push(obj(vec![
            ("dependency_id", s(&dependency_id)),
            ("dependency_key", s(&dependency_key)),
            ("name", s(&name)),
            ("alias", match &alias {
                Some(text) => s(text),
                None => Null,
            }),
            ("requirement", match &classified.requirement {
                Some(text) => s(text),
                None => Null,
            }),
            ("source", s(classified.source)),
            ("source_detail", match &classified.source_detail {
                Some(text) => s(text),
                None => Null,
            }),
            ("registry", match &classified.registry {
                Some(text) => s(text),
                None => Null,
            }),
            ("declared_by", s(declared_by)),
            ("optional", flag(optional)),
            ("default_features", match default_features {
                Some(value) => flag(value),
                None => Null,
            }),
            ("features", strings(&features)),
            ("target", match &table.target {
                Some(text) => s(text),
                None => Null,
            }),
            ("source_pointer", s(pointer)),
        ]));
        let problems = declaration_problems(declaration, declared_by, legacy_status);
        if problems.is_empty() {
            return Ok(());
        }
        self.diagnostic(
            sha,
            "invalid-dependency-declaration",
            pointer,
            &format!("Dependency \"{key}\" declares {}.", problems.join("; ")),
        )
    }
}

fn declaration_field<'a>(value: &'a Toml, key: &str) -> Option<&'a Toml> {
    match value {
        Toml::Table(entries) => entries.iter().find(|(name, _)| name == key).map(|(_, value)| value),
        _ => None,
    }
}

fn string_field(value: &Toml, key: &str) -> Option<String> {
    match declaration_field(value, key) {
        Some(Toml::Str(text)) => Some(text.clone()),
        _ => None,
    }
}

fn string_array_field(value: &Toml, key: &str) -> Option<Vec<String>> {
    match declaration_field(value, key) {
        Some(Toml::Arr(items)) if items.iter().all(|item| matches!(item, Toml::Str(_))) => Some(
            items
                .iter()
                .map(|item| match item {
                    Toml::Str(text) => text.clone(),
                    _ => unreachable!(),
                })
                .collect(),
        ),
        _ => None,
    }
}

fn classify_declaration(value: &Toml) -> Option<Classified> {
    let version = string_field(value, "version");
    let declared_registry = [string_field(value, "registry"), string_field(value, "registry-index")]
        .into_iter()
        .flatten()
        .next();
    let registry = declared_registry.map(|text| credential_free(&text));
    if matches!(declaration_field(value, "workspace"), Some(Toml::Bool(true))) {
        return Some(Classified {
            source: "workspace",
            source_detail: None,
            requirement: version,
            registry,
        });
    }
    if let Some(path) = string_field(value, "path") {
        return Some(Classified {
            source: "path",
            source_detail: Some(path),
            requirement: version,
            registry,
        });
    }
    if let Some(git) = string_field(value, "git") {
        let mut detail = credential_free(&git);
        for key in ["rev", "tag", "branch"] {
            if let Some(revision) = string_field(value, key) {
                detail.push(' ');
                detail.push_str(key);
                detail.push('=');
                detail.push_str(&revision);
            }
        }
        return Some(Classified {
            source: "git",
            source_detail: Some(detail),
            requirement: version,
            registry,
        });
    }
    if let Some(requirement) = version {
        return Some(Classified {
            source: "registry",
            source_detail: registry.clone(),
            requirement: Some(requirement),
            registry,
        });
    }
    None
}

fn default_features_value(value: &Toml, source: &str, legacy_status: LegacyStatus) -> Option<bool> {
    if let Some(modern) = declaration_field(value, "default-features") {
        return match modern {
            Toml::Bool(flag) => Some(*flag),
            _ => None,
        };
    }
    let legacy = declaration_field(value, "default_features");
    if legacy.is_some() && legacy_status != LegacyStatus::Supported {
        return None;
    }
    match legacy {
        Some(Toml::Bool(flag)) => Some(*flag),
        Some(_) => None,
        None => {
            if source == "workspace" {
                None
            } else {
                Some(true)
            }
        }
    }
}

fn declaration_problems(value: &Toml, declared_by: &str, legacy_status: LegacyStatus) -> Vec<String> {
    let mut problems = Vec::new();
    match declaration_field(value, "optional") {
        Some(Toml::Bool(_)) => {
            if declared_by == "workspace" {
                problems.push("optional = true in [workspace.dependencies]".into());
            }
        }
        Some(_) => problems.push("optional is not a boolean".into()),
        None => {}
    }
    if let Some(modern) = declaration_field(value, "default-features") {
        if !matches!(modern, Toml::Bool(_)) {
            problems.push("default-features is not a boolean".into());
        }
    }
    if let Some(legacy) = declaration_field(value, "default_features") {
        if !matches!(legacy, Toml::Bool(_)) {
            problems.push("default_features is not a boolean".into());
        }
        if legacy_status == LegacyStatus::Unsupported {
            problems.push("default_features is unsupported in edition 2024 or later".into());
        }
        if legacy_status == LegacyStatus::Unknown {
            problems.push("default_features support is unknown because the package edition is inherited or unreadable".into());
        }
    }
    if declaration_field(value, "features").is_some() && string_array_field(value, "features").is_none() {
        problems.push("features is not an array of strings".into());
    }
    if let Some(package) = declaration_field(value, "package") {
        if !matches!(package, Toml::Str(_)) {
            problems.push("package is not a string".into());
        }
    }
    for key in ["registry", "registry-index", "rev", "tag", "branch"] {
        if let Some(field) = declaration_field(value, key) {
            if !matches!(field, Toml::Str(_)) {
                problems.push(format!("{key} is not a string"));
            }
        }
    }
    if string_field(value, "path").is_some() && string_field(value, "git").is_some() {
        problems.push("path and git are both declared".into());
    }
    let workspace_true = matches!(declaration_field(value, "workspace"), Some(Toml::Bool(true)));
    if !workspace_true
        && string_field(value, "registry").is_some()
        && string_field(value, "registry-index").is_some()
    {
        problems.push("registry and registry-index are both declared".into());
    }
    problems
}

/// Upstream `inheritedSetting`: the outer Option reports whether the field
/// is present; the inner Option carries the value, where None means the
/// present value is neither a string nor a `workspace = true` inheritance.
fn inherited_setting(value: Option<&Toml>) -> Option<Option<String>> {
    let value = value?;
    match value {
        Toml::Str(text) => Some(Some(text.clone())),
        Toml::Table(_) => {
            if matches!(declaration_field(value, "workspace"), Some(Toml::Bool(true))) {
                Some(Some("inherited".to_string()))
            } else {
                Some(None)
            }
        }
        _ => Some(None),
    }
}

enum TableFailure<'a> {
    Absent,
    Malformed,
    Table(&'a Vec<(String, Toml)>),
}

fn table_failure(value: Option<&Toml>) -> TableFailure<'_> {
    match value {
        None => TableFailure::Absent,
        Some(Toml::Table(entries)) => TableFailure::Table(entries),
        Some(_) => TableFailure::Malformed,
    }
}

fn string_array(value: Option<&Toml>) -> Option<Vec<String>> {
    match value? {
        Toml::Arr(items) if items.iter().all(|item| matches!(item, Toml::Str(_))) => Some(
            items
                .iter()
                .map(|item| match item {
                    Toml::Str(text) => text.clone(),
                    _ => unreachable!(),
                })
                .collect(),
        ),
        _ => None,
    }
}

fn collect_tables(
    inventory: &mut Inventory,
    sha: &str,
    dependency_tables: &mut Vec<DependencyTable>,
    container: &[(String, Toml)],
    prefix: &str,
    target: Option<&str>,
) -> Result<(), String> {
    for name in DEPENDENCY_TABLES {
        let value = container.iter().find(|(key, _)| key == name).map(|(_, value)| value);
        match table_failure(value) {
            TableFailure::Absent => continue,
            TableFailure::Malformed => {
                inventory.diagnostic(
                    sha,
                    "invalid-dependency-table",
                    &format!("{prefix}{name}"),
                    &format!("[{}{name}] is present but is not a table.", &prefix[1..]),
                )?;
            }
            TableFailure::Table(entries) => {
                dependency_tables.push(DependencyTable {
                    pointer: format!("{prefix}{name}"),
                    target: target.map(str::to_string),
                    declared_by: "package",
                    legacy_name: match name {
                        "dev_dependencies" => Some("dev_dependencies"),
                        "build_dependencies" => Some("build_dependencies"),
                        _ => None,
                    },
                    entries: entries.clone(),
                });
            }
        }
    }
    Ok(())
}

fn parse_manifest(document: &Toml, artifact: &Artifact) -> Out {
    let entries: &Vec<(String, Toml)> = match document {
        Toml::Table(entries) => entries,
        _ => return Err("Expected a TOML document at the root of the manifest.".into()),
    };
    let find = |key: &str| entries.iter().find(|(name, _)| name == key).map(|(_, value)| value);
    let sha = artifact.sha256.as_str();

    let workspace_value = find("workspace");
    let package_key = if find("package").is_none() && find("project").is_some() {
        "project"
    } else {
        "package"
    };
    let package_value = find(package_key);

    if workspace_value.is_some() && !matches!(workspace_value, Some(Toml::Table(_))) {
        return Err("[workspace] is present but is not a table.".into());
    }
    if package_value.is_some() && !matches!(package_value, Some(Toml::Table(_))) {
        return Err(format!("[{package_key}] is present but is not a table."));
    }
    if package_value.is_none() && workspace_value.is_none() {
        return Err("Manifest declares neither a [package] nor a [workspace] table.".into());
    }
    let workspace_entries: Option<&Vec<(String, Toml)>> = match workspace_value {
        Some(Toml::Table(entries)) => Some(entries),
        _ => None,
    };
    let workspace_find = |key: &str| {
        workspace_entries.and_then(|entries| {
            entries.iter().find(|(name, _)| name == key).map(|(_, value)| value)
        })
    };

    let mut inventory = Inventory::new();

    let members = string_array(workspace_find("members")).unwrap_or_default();
    let excludes = string_array(workspace_find("exclude")).unwrap_or_default();
    inventory.expanded_bytes(&[Fact::Strings(&members), Fact::Strings(&excludes)])?;
    for (field, present) in [
        ("members", workspace_find("members")),
        ("exclude", workspace_find("exclude")),
    ] {
        if present.is_some() && string_array(present).is_none() {
            inventory.diagnostic(
                sha,
                "invalid-manifest-form",
                &format!("/workspace/{field}"),
                &format!("workspace.{field} is not an array of strings."),
            )?;
        }
    }

    let mut dependency_tables: Vec<DependencyTable> = Vec::new();
    collect_tables(&mut inventory, sha, &mut dependency_tables, entries, "/", None)?;

    match table_failure(find("target")) {
        TableFailure::Malformed => {
            inventory.diagnostic(
                sha,
                "invalid-dependency-table",
                "/target",
                "[target] is present but is not a table.",
            )?;
        }
        TableFailure::Table(target_entries) => {
            for (condition, value) in target_entries.iter() {
                let container = match value {
                    Toml::Table(entries) => entries.clone(),
                    _ => {
                        inventory.diagnostic(
                            sha,
                            "invalid-dependency-table",
                            &format!("/target/{}", pointer_part(condition)),
                            &format!("Target \"{condition}\" is not a table."),
                        )?;
                        continue;
                    }
                };
                let pointer = format!("/target/{}/", pointer_part(condition));
                collect_tables(&mut inventory, sha, &mut dependency_tables, &container, &pointer, Some(condition))?;
            }
        }
        TableFailure::Absent => {}
    }

    if workspace_entries.is_some() {
        match table_failure(workspace_find("dependencies")) {
            TableFailure::Malformed => {
                inventory.diagnostic(
                    sha,
                    "invalid-dependency-table",
                    "/workspace/dependencies",
                    "workspace.dependencies is not a table.",
                )?;
            }
            TableFailure::Table(entries) => {
                dependency_tables.push(DependencyTable {
                    pointer: "/workspace/dependencies".into(),
                    target: None,
                    declared_by: "workspace",
                    legacy_name: None,
                    entries: entries.clone(),
                });
            }
            TableFailure::Absent => {}
        }
    }

    if let Some(Toml::Table(package_entries)) = package_value {
        let name = match package_entries
            .iter()
            .find(|(key, _)| key == "name")
            .map(|(_, value)| value)
        {
            Some(Toml::Str(text)) => text.clone(),
            _ => return Err(format!("[{package_key}].name is absent or is not a string.")),
        };
        for key in ["version", "edition", "rust-version"] {
            let value = package_entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value);
            if value.is_some() && inherited_setting(value).is_some_and(|inner| inner.is_none()) {
                inventory.diagnostic(
                    sha,
                    "invalid-package-table",
                    &format!("/{package_key}/{key}"),
                    &format!("[{package_key}].{key} is neither a string nor a `workspace = true` inheritance."),
                )?;
            }
        }
        let version = inherited_setting(
            package_entries
                .iter()
                .find(|(key, _)| key == "version")
                .map(|(_, value)| value),
        )
        .unwrap_or(None);
        let edition = inherited_setting(
            package_entries
                .iter()
                .find(|(key, _)| key == "edition")
                .map(|(_, value)| value),
        )
        .unwrap_or(None);
        let rust_version = inherited_setting(
            package_entries
                .iter()
                .find(|(key, _)| key == "rust-version")
                .map(|(_, value)| value),
        )
        .unwrap_or(None);
        if package_entries.iter().any(|(key, _)| key == "edition") {
            match edition.as_deref() {
                Some(text) if text.len() == 4 && text.chars().all(|character| character.is_ascii_digit()) => {
                    if text.parse::<i64>().is_ok_and(|value| value >= 2024) {
                        inventory.package_legacy_status = LegacyStatus::Unsupported;
                    } else {
                        inventory.package_legacy_status = LegacyStatus::Unknown;
                    }
                }
                _ => inventory.package_legacy_status = LegacyStatus::Unknown,
            }
        }
        if package_key == "project" {
            match inventory.package_legacy_status {
                LegacyStatus::Unsupported => {
                    return Err("[project] is unsupported in edition 2024 or later. Use [package].".into());
                }
                LegacyStatus::Unknown => {
                    inventory.diagnostic(
                        sha,
                        "invalid-package-table",
                        "/project",
                        "[project] support is unknown because the package edition could not be established.",
                    )?;
                }
                LegacyStatus::Supported => {}
            }
        }
        inventory.expanded_bytes(&[
            Fact::Text(&name),
            Fact::Text(version.as_deref().unwrap_or("")),
            Fact::Text(edition.as_deref().unwrap_or("")),
            Fact::Text(rust_version.as_deref().unwrap_or("")),
        ])?;
        let package_id = identity("cargo_package", &[sha, &name]);
        inventory.packages.push(PackageRecord {
            package_id,
            name,
            version,
            edition,
            rust_version,
        });
    }

    for table in dependency_tables.iter() {
        if let Some(legacy_name) = table.legacy_name {
            if inventory.package_legacy_status == LegacyStatus::Unsupported {
                inventory.diagnostic(
                    sha,
                    "invalid-dependency-table",
                    &table.pointer,
                    &format!(
                        "Cargo edition 2024 or later does not support \"{legacy_name}\". Use \"{}\".",
                        legacy_name.replace('_', "-")
                    ),
                )?;
            }
        }
        for (key, value) in table.entries.iter() {
            let pointer = format!("{}/{}", table.pointer, pointer_part(key));
            inventory.dependency(sha, key, value, table, &pointer)?;
        }
    }

    match table_failure(find("features")) {
        TableFailure::Malformed => {
            inventory.diagnostic(
                sha,
                "invalid-feature-table",
                "/features",
                "[features] is present but is not a table.",
            )?;
        }
        TableFailure::Table(feature_entries) => {
            for (name, value) in feature_entries.iter() {
                let enables = match value {
                    Toml::Arr(items) if items.iter().all(|item| matches!(item, Toml::Str(_))) => Some(
                        items
                            .iter()
                            .map(|item| match item {
                                Toml::Str(text) => text.clone(),
                                _ => unreachable!(),
                            })
                            .collect::<Vec<String>>(),
                    ),
                    _ => None,
                };
                let Some(enables) = enables else {
                    inventory.diagnostic(
                        sha,
                        "invalid-feature-table",
                        &format!("/features/{}", pointer_part(name)),
                        &format!("Feature \"{name}\" is not an array of strings."),
                    )?;
                    continue;
                };
                let pointer = format!("/features/{}", pointer_part(name));
                inventory.expanded_bytes(&[
                    Fact::Text(name),
                    Fact::Text(&pointer),
                    Fact::Strings(&enables),
                ])?;
                inventory.features.push(obj(vec![
                    ("name", s(name)),
                    ("enables", strings(&enables)),
                    ("source_pointer", s(&pointer)),
                ]));
            }
        }
        TableFailure::Absent => {}
    }

    for name in ["patch", "replace"] {
        if find(name).is_some() {
            inventory.diagnostic(
                sha,
                "unsupported-manifest-form",
                &format!("/{name}"),
                &format!("[{name}] overrides dependency sources and is not inventoried; source coverage is partial."),
            )?;
        }
    }

    let mut workspace_dependencies = 0usize;
    let mut inherited_dependencies = 0usize;
    let mut git_dependencies = 0usize;
    let mut path_dependencies = 0usize;
    let mut target_dependencies = 0usize;
    for dependency in &inventory.dependencies {
        let Json::Obj(fields) = dependency else { unreachable!() };
        let text_of = |key: &str| match fields.get(key) {
            Some(Json::Str(text)) => Some(text.as_str()),
            _ => None,
        };
        if text_of("declared_by") == Some("workspace") {
            workspace_dependencies += 1;
        }
        if text_of("source") == Some("workspace") {
            inherited_dependencies += 1;
        }
        if text_of("source") == Some("git") {
            git_dependencies += 1;
        }
        if text_of("source") == Some("path") {
            path_dependencies += 1;
        }
        if fields.get("target").is_some_and(|value| !matches!(value, Json::Null)) {
            target_dependencies += 1;
        }
    }

    let resolver = workspace_find("resolver")
        .and_then(|value| match value {
            Toml::Str(text) => Some(text.clone()),
            _ => None,
        })
        .or_else(|| {
            let package_entries = match package_value {
                Some(Toml::Table(entries)) => entries,
                _ => return None,
            };
            package_entries
                .iter()
                .find(|(key, _)| key == "resolver")
                .and_then(|(_, value)| match value {
                    Toml::Str(text) => Some(text.clone()),
                    _ => None,
                })
        });

    let manifest_id = format!("cargo_manifest_{sha}");
    let packages_json: Vec<Json> = inventory
        .packages
        .iter()
        .map(|record| {
            obj(vec![
                ("package_id", s(&record.package_id)),
                ("name", s(&record.name)),
                ("version", match &record.version {
                    Some(text) => s(text),
                    None => Null,
                }),
                ("edition", match &record.edition {
                    Some(text) => s(text),
                    None => Null,
                }),
                ("rust_version", match &record.rust_version {
                    Some(text) => s(text),
                    None => Null,
                }),
                ("source_pointer", s(&format!("/{package_key}"))),
                ("is_workspace_root", flag(workspace_value.is_some())),
            ])
        })
        .collect();

    Ok(obj(vec![
        ("manifest_id", s(&manifest_id)),
        ("format", s("cargo-toml")),
        (
            "artifact",
            obj(vec![
                ("path", s(&artifact.path)),
                ("sha256", s(&artifact.sha256)),
                ("bytes", n_u64(artifact.bytes as u64)),
            ]),
        ),
        (
            "workspace",
            obj(vec![
                ("members", strings(&members)),
                ("excludes", strings(&excludes)),
                ("resolver", match &resolver {
                    Some(text) => s(text),
                    None => Null,
                }),
            ]),
        ),
        ("packages", Arr(packages_json)),
        ("dependencies", Arr(inventory.dependencies.clone())),
        ("features", Arr(inventory.features.clone())),
        ("diagnostics", Arr(inventory.diagnostics.clone())),
        (
            "summary",
            obj(vec![
                ("packages", n_u64(inventory.packages.len() as u64)),
                ("dependencies", n_u64(inventory.dependencies.len() as u64)),
                ("workspace_dependencies", n_u64(workspace_dependencies as u64)),
                ("inherited_dependencies", n_u64(inherited_dependencies as u64)),
                ("git_dependencies", n_u64(git_dependencies as u64)),
                ("path_dependencies", n_u64(path_dependencies as u64)),
                ("target_dependencies", n_u64(target_dependencies as u64)),
                ("diagnostics", n_u64(inventory.diagnostics.len() as u64)),
            ]),
        ),
        (
            "source_coverage",
            obj(vec![
                ("scope", s("single-manifest-declarations")),
                (
                    "status",
                    s(if inventory.diagnostics.is_empty() {
                        "complete-within-scope"
                    } else {
                        "partial"
                    }),
                ),
                ("lockfile", s("not-read")),
                ("resolution", s("not-attempted")),
                ("workspace_member_manifests", s("not-read")),
                ("build_scripts", s("not-executed")),
                ("duplicate_toml_tables", s("rejected")),
            ]),
        ),
        (
            "limitations",
            strings(&LIMITATIONS.iter().map(|item| item.to_string()).collect::<Vec<String>>()),
        ),
    ]))
}

pub fn run(args: &Json) -> Out {
    let path = require_text(args, "path")?;
    if !path.starts_with('/') {
        return Err("path must be an absolute path".into());
    }
    if let Some(format) = opt_text(args, "format")? {
        if format != "cargo-toml" {
            return Err("format must be cargo-toml".into());
        }
    }
    let max_file_bytes =
        opt_i64(args, "max_file_bytes", CARGO_MANIFEST_MAX_FILE_BYTES, 1, CARGO_MANIFEST_MAX_FILE_BYTES)?
            as usize;

    let bytes = crate::plist::read_bytes(&path, max_file_bytes)?;
    let digest = crate::plist::sha256(&bytes);
    if bytes.contains(&0) {
        return Err("Manifest bytes contain a NUL byte, so the file is not TOML text.".into());
    }
    if std::str::from_utf8(&bytes).is_err() {
        return Err(format!("Manifest at {path} is not valid UTF-8 TOML text."));
    }
    let document =
        parse_toml(&bytes).map_err(|detail| format!("Manifest at {path} is not valid TOML: {detail}"))?;
    let artifact = Artifact {
        path,
        sha256: digest,
        bytes: bytes.len(),
    };
    parse_manifest(&document, &artifact)
}