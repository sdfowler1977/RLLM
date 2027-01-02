//! Rust source frontend: a hand-written tokenizer plus a structural
//! extractor. No third-party parser; std only. The tokenizer is
//! comment-, string-, raw-string-, char- and lifetime-aware so keywords
//! inside literals never reach the structural pass. The extractor emits
//! items, members, call sites, type references, imports, modules,
//! attributes and implements relations with explicit resolution states;
//! anything it cannot resolve stays visible as unresolved instead of being
//! dropped.
use super::model::{Builder, EdgeKind, NodeKind};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TokKind {
    Ident,
    Punct,
    Literal,
}

#[derive(Clone, Copy)]
pub struct Token {
    pub kind: TokKind,
    pub start: usize,
    pub end: usize,
    pub line: u32,
}

/// Pending resolutions consumed after every file is parsed, once the full
/// definition name index exists.
pub enum Pending {
    CallSite { node: u32, callee: String, macro_call: bool },
    TypeRef { node: u32, last_segment: String },
    Import { node: u32, last_segment: String, glob: bool },
    Mod { node: u32, name: String, current_file: u32 },
    ImplMember { node: u32, owner_type: String },
    /// An `impl Trait for Type` relation. `lexical` records which frontend
    /// observed it so the resolved edge can carry its confidence.
    ImplTrait { target: String, trait_name: String, lexical: bool },
    TraitSuper { sub: u32, super_name: String },
}

const CONTROL_HEADS: &[&str] = &[
    "if", "for", "while", "loop", "match", "return", "catch", "switch", "do", "else", "where",
    "in", "as", "is", "ref", "move", "yield", "await", "unsafe", "dyn", "impl", "fn", "struct",
    "enum", "trait", "type", "const", "static", "mod", "use", "pub", "crate", "super", "self",
    "true", "false", "let",
];

const MODIFIERS: &[&str] = &["pub", "unsafe", "async", "default", "extern"];

const ITEM_KEYWORDS: &[&str] = &[
    "use", "mod", "fn", "struct", "enum", "union", "trait", "type", "const", "static", "impl",
    "macro_rules", "macro", "extern",
];

const SIGNATURE_LIMIT: usize = 400;
const TEXT_LIMIT: usize = 300;

pub fn tokenize(text: &str) -> Vec<Token> {
    let b = text.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' | 0x0c => i += 1,
            b'/' if i + 1 < b.len() && b[i + 1] == b'/' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => {
                i = block_comment(b, i, &mut line);
            }
            b'"' => {
                let start = i;
                i = quoted(b, i, &mut line);
                out.push(Token { kind: TokKind::Literal, start, end: i, line });
            }
            b'\'' => {
                let start = i;
                i = char_or_lifetime(b, i, &mut line);
                let kind = if b[start] == b'\'' && i > start + 1 && b[i - 1] == b'\'' {
                    TokKind::Literal
                } else {
                    TokKind::Ident
                };
                out.push(Token { kind, start, end: i, line });
            }
            b'r' if raw_string_ahead(b, i) => {
                let start = i;
                i = raw_string(b, i, &mut line);
                out.push(Token { kind: TokKind::Literal, start, end: i, line });
            }
            b'b' if i + 1 < b.len() && (b[i + 1] == b'"' || b[i + 1] == b'\'') => {
                let start = i;
                i += 1;
                if b[i] == b'"' {
                    i = quoted(b, i, &mut line);
                } else {
                    i = char_or_lifetime(b, i, &mut line);
                }
                out.push(Token { kind: TokKind::Literal, start, end: i, line });
            }
            c if is_ident_start(c) => {
                let start = i;
                while i < b.len() && is_ident_part(b[i]) {
                    i += 1;
                }
                out.push(Token { kind: TokKind::Ident, start, end: i, line });
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
                    i += 1;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                }
                out.push(Token { kind: TokKind::Literal, start, end: i, line });
            }
            _ => {
                let start = i;
                i = punct(b, i);
                out.push(Token { kind: TokKind::Punct, start, end: i, line });
            }
        }
    }
    out
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80
}

fn is_ident_part(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

fn block_comment(b: &[u8], mut i: usize, line: &mut u32) -> usize {
    let mut depth = 1usize;
    i += 2;
    while i < b.len() && depth > 0 {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            if b[i] == b'\n' {
                *line += 1;
            }
            i += 1;
        }
    }
    i
}

fn quoted(b: &[u8], mut i: usize, line: &mut u32) -> usize {
    // b[i] == '"'
    i += 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            b'\n' => {
                *line += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    i
}

fn raw_string_ahead(b: &[u8], i: usize) -> bool {
    // b[i] == 'r'
    let mut j = i + 1;
    while j < b.len() && b[j] == b'#' {
        j += 1;
    }
    j < b.len() && b[j] == b'"'
}

fn raw_string(b: &[u8], mut i: usize, line: &mut u32) -> usize {
    // b[i] == 'r', possibly a byte-raw prefix was already consumed by caller
    i += 1;
    let mut hashes = 0usize;
    while i < b.len() && b[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= b.len() || b[i] != b'"' {
        return i;
    }
    i += 1;
    while i < b.len() {
        if b[i] == b'"' {
            let mut seen = 0usize;
            let mut j = i + 1;
            while j < b.len() && seen < hashes && b[j] == b'#' {
                seen += 1;
                j += 1;
            }
            if seen == hashes {
                return j;
            }
        }
        if b[i] == b'\n' {
            *line += 1;
        }
        i += 1;
    }
    i
}

fn char_or_lifetime(b: &[u8], mut i: usize, _line: &mut u32) -> usize {
    // b[i] == '\''
    i += 1;
    if i < b.len() && b[i] == b'\\' {
        i += 1;
        if i < b.len() && b[i] == b'u' {
            // \u{...}
            i += 1;
            if i < b.len() && b[i] == b'{' {
                while i < b.len() && b[i] != b'}' {
                    i += 1;
                }
                if i < b.len() {
                    i += 1;
                }
            }
        } else {
            i += 1;
        }
        if i < b.len() && b[i] == b'\'' {
            return i + 1;
        }
        return i;
    }
    while i < b.len() && is_ident_part(b[i]) {
        i += 1;
    }
    if i < b.len() && b[i] == b'\'' {
        return i + 1;
    }
    i
}

fn punct(b: &[u8], i: usize) -> usize {
    const TWO: &[&[u8]] = &[
        b"<<=", b">>=", b"::", b"->", b"=>", b"==", b"!=", b"<=", b">=", b"&&", b"||", b"+=",
        b"-=", b"*=", b"/=", b"^=", b"|=", b"&=", b"%=", b"..",
    ];
    for candidate in TWO {
        if i + candidate.len() <= b.len() && &b[i..i + candidate.len()] == *candidate {
            // ".." must not swallow "..="
            if *candidate == b".." && i + 2 < b.len() && b[i + 2] == b'=' {
                return i + 3;
            }
            return i + candidate.len();
        }
    }
    i + 1
}

/// Byte offsets of every line start, for span line lookup.
pub fn line_starts(text: &str) -> Vec<u64> {
    let mut out = vec![0u64];
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            out.push((index + 1) as u64);
        }
    }
    out
}

pub fn line_at(starts: &[u64], offset: usize) -> u32 {
    // Number of line starts <= offset.
    match starts.binary_search(&(offset as u64)) {
        Ok(index) => index as u32 + 1,
        Err(index) => index as u32,
    }
}

struct Body<'a> {
    /// Contains-edge source for child items (file or module node).
    owner: u32,
    file: u32,
    /// Impl/trait target name for member attribution.
    owner_type: Option<&'a str>,
    /// Trait node that directly owns its methods, when this is a trait body.
    method_owner_node: Option<u32>,
}

pub struct Extractor<'a> {
    pub text: &'a str,
    pub tokens: Vec<Token>,
    pub starts: Vec<u64>,
    pub file: u32,
    pub file_node: u32,
}

impl<'a> Extractor<'a> {
    pub fn new(text: &'a str, file: u32, file_node: u32) -> Extractor<'a> {
        Extractor { text, tokens: tokenize(text), starts: line_starts(text), file, file_node }
    }

    pub fn extract(&mut self, b: &mut Builder, pending: &mut Vec<Pending>) {
        let body = Body { owner: self.file_node, file: self.file, owner_type: None, method_owner_node: None };
        self.scan_body(b, pending, 0, self.tokens.len(), &body, None);
    }

    fn line(&self, token: &Token) -> u32 {
        token.line
    }

    fn slice(&self, start_token: usize, end_token: usize) -> String {
        let tokens = &self.tokens;
        let Some(first) = tokens.get(start_token) else { return String::new() };
        let last = tokens.get(end_token.saturating_sub(1));
        let end = last.map(|token| token.end).unwrap_or(first.end);
        let raw = &self.text[first.start..end.min(self.text.len())];
        bounded(raw, TEXT_LIMIT)
    }

    fn signature_between(&self, from: usize, to: usize) -> String {
        let tokens = &self.tokens;
        let Some(first) = tokens.get(from) else { return String::new() };
        let end = to.min(tokens.len()).saturating_sub(1);
        let Some(last) = tokens.get(end) else { return String::new() };
        let raw = &self.text[first.start..last.end.min(self.text.len())];
        let flat = raw.replace('\n', " ").replace('\r', " ");
        let mut out = String::new();
        let mut spaces = 0;
        for c in flat.chars() {
            if c == ' ' {
                spaces += 1;
                if spaces > 1 {
                    continue;
                }
            } else {
                spaces = 0;
            }
            out.push(c);
        }
        bounded(out.trim(), SIGNATURE_LIMIT)
    }

    /// Scan a token region [start, end). Emits items, members, call sites,
    /// attributes and nested items. Returns the index just past `end`'s
    /// region (callers slice regions already, so this returns end).
    fn scan_body(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, start: usize, end: usize, body: &Body, in_fn: Option<u32>) -> usize {
        let mut item_ok = true;
        let mut mods: Vec<String> = Vec::new();
        let mut pending_attribute: Option<u32> = None;
        let mut j = start;
        while j < end {
            let token = self.tokens[j];
            let next = self.tokens.get(j + 1).copied();
            match token.kind {
                TokKind::Punct => {
                    let text = &self.text[token.start..token.end];
                    match text {
                        ";" | "{" | "}" => {
                            item_ok = true;
                            j += 1;
                            continue;
                        }
                        "#" => {
                            // Attribute: #[...] or #![...]
                            let (attribute_end, inner) = self.attribute_at(j);
                            if let Some(attribute_end) = attribute_end {
                                let node = self.add_attribute(b, j, attribute_end, body, in_fn, inner);
                                pending_attribute = Some(node);
                                j = attribute_end;
                                item_ok = true;
                                continue;
                            }
                            item_ok = false;
                            j += 1;
                            continue;
                        }
                        "(" | ")" | "[" | "]" | "," | ":" | "." | "::" | "!" | "?" | "*" | "&"
                        | "<" | ">" | "+" | "-" | "/" | "%" | "^" | "|" | "=" => {
                            item_ok = false;
                            j += 1;
                            continue;
                        }
                        _ => {
                            item_ok = false;
                            j += 1;
                            continue;
                        }
                    }
                }
                TokKind::Literal => {
                    item_ok = false;
                    j += 1;
                    continue;
                }
                TokKind::Ident => {
                    let word = &self.text[token.start..token.end];
                    if item_ok && MODIFIERS.contains(&word) {
                        mods.push(word.to_owned());
                        // extern "ABI" — consume the ABI literal to keep the
                        // modifier chain intact.
                        if word == "extern" {
                            if let Some(next) = next {
                                if next.kind == TokKind::Literal {
                                    j += 1;
                                }
                            }
                        }
                        // pub(crate) / pub(super) / pub(in path) — consume the
                        // visibility group so the modifier chain stays intact.
                        if word == "pub" {
                            if let Some(next) = next {
                                if next.kind == TokKind::Punct
                                    && &self.text[next.start..next.end] == "("
                                {
                                    j = matching_paren(&self.tokens, &self.text, j + 1);
                                }
                            }
                        }
                        item_ok = true;
                        j += 1;
                        continue;
                    }
                    if item_ok && word == "const" {
                        if let Some(next) = next {
                            if next.kind == TokKind::Ident {
                                let following = &self.text[next.start..next.end];
                                if following == "fn" || following == "static" {
                                    mods.push("const".to_owned());
                                    item_ok = true;
                                    j += 1;
                                    continue;
                                }
                            }
                        }
                    }
                    if item_ok && ITEM_KEYWORDS.contains(&word) {
                        let before = j;
                        j = self.parse_item(b, pending, j, end, body, in_fn, &mut mods, &mut pending_attribute);
                        if j <= before {
                            j = before + 1;
                        }
                        item_ok = true;
                        continue;
                    }
                    // Call-site detection: ident followed by "(" or "!(".
                    if let Some(next) = next {
                        let macro_call = next.kind == TokKind::Punct
                            && &self.text[next.start..next.end] == "!"
                            && self.tokens.get(j + 2).is_some_and(|later| {
                                later.kind == TokKind::Punct && &self.text[later.start..later.end] == "("
                            });
                        let direct = next.kind == TokKind::Punct && &self.text[next.start..next.end] == "(";
                        if direct || macro_call {
                            if let Some(owner) = self.call_chain(j) {
                                if !CONTROL_HEADS.contains(&owner.0.as_str()) {
                                    self.add_callsite(b, pending, body, in_fn, j, &owner.0, owner.1, macro_call);
                                    j += 1;
                                    item_ok = false;
                                    continue;
                                }
                            }
                        }
                    }
                    item_ok = false;
                    j += 1;
                    continue;
                }
            }
        }
        end
    }

    /// Build the callee chain ending at token index `index`: idents joined by
    /// "::" or "." backwards, bounded to 8 segments. Returns (text, segment
    /// count).
    fn call_chain(&self, index: usize) -> Option<(String, usize)> {
        let token = self.tokens.get(index)?;
        if token.kind != TokKind::Ident {
            return None;
        }
        let mut segments: Vec<&str> = vec![&self.text[token.start..token.end]];
        let mut end = token.start;
        let mut count = 0usize;
        let mut k = index;
        while count < 8 {
            if k == 0 {
                break;
            }
            let separator = self.tokens.get(k - 1)?;
            if separator.kind != TokKind::Punct {
                break;
            }
            let separator_text = &self.text[separator.start..separator.end];
            if separator_text != "::" && separator_text != "." {
                break;
            }
            let ident = self.tokens.get(k - 2)?;
            if ident.kind != TokKind::Ident {
                break;
            }
            segments.push(&self.text[ident.start..ident.end]);
            end = ident.start;
            k -= 2;
            count += 1;
        }
        segments.reverse();
        // The chain text is the source span from the first segment's start
        // through the final identifier, keeping the real separators.
        let raw = &self.text[end..token.end];
        Some((bounded(raw, TEXT_LIMIT), segments.len()))
    }

    fn add_callsite(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, body: &Body, in_fn: Option<u32>, at: usize, callee: &str, _segments: usize, macro_call: bool) {
        let token = self.tokens[at];
        let owner = in_fn.unwrap_or(body.owner);
        let mut detail = BTreeMap::new();
        detail.insert("call_kind".into(), if macro_call { "macro".into() } else { "call".into() });
        detail.insert("resolution".into(), "pending".into());
        detail.insert("granularity".into(), "structural".into());
        let node = b.add_node(
            NodeKind::CallSite,
            callee,
            Some(body.file),
            token.line,
            token.line,
            token.start as u64,
            token.end as u64,
            callee,
            detail,
        );
        b.add_edge(owner, node, EdgeKind::Contains, BTreeMap::new());
        pending.push(Pending::CallSite { node, callee: callee.to_owned(), macro_call });
    }

    /// Attribute at token `hash_index` (`#` or `#!`). Returns the index past
    /// the closing bracket and whether it is an inner attribute.
    fn attribute_at(&self, hash_index: usize) -> (Option<usize>, bool) {
        let tokens = &self.tokens;
        let mut j = hash_index + 1;
        let inner = tokens.get(j).is_some_and(|token| {
            token.kind == TokKind::Punct && &self.text[token.start..token.end] == "!"
        });
        if inner {
            j += 1;
        }
        let Some(open) = tokens.get(j) else { return (None, inner) };
        if open.kind != TokKind::Punct || &self.text[open.start..open.end] != "[" {
            return (None, inner);
        }
        let mut depth = 0usize;
        while j < tokens.len() {
            let token = tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "[" {
                    depth += 1;
                } else if text == "]" {
                    depth -= 1;
                    if depth == 0 {
                        return (Some(j + 1), inner);
                    }
                }
            }
            j += 1;
        }
        (None, inner)
    }

    fn add_attribute(&mut self, b: &mut Builder, from: usize, to: usize, body: &Body, in_fn: Option<u32>, inner: bool) -> u32 {
        let first = self.tokens[from.min(self.tokens.len() - 1)];
        let text = self.slice(from, to);
        let owner = in_fn.unwrap_or(body.owner);
        let mut detail = BTreeMap::new();
        detail.insert("text".into(), text.clone());
        if inner {
            detail.insert("scope".into(), "inner".into());
        }
        let name = text.lines().next().unwrap_or("").trim().to_owned();
        let node = b.add_node(
            NodeKind::Attribute,
            &name,
            Some(body.file),
            first.line,
            self.tokens.get(to.saturating_sub(1)).map(|token| token.line).unwrap_or(first.line),
            first.start as u64,
            self.tokens
                .get(to.saturating_sub(1))
                .map(|token| token.end)
                .unwrap_or(first.end) as u64,
            &text,
            detail,
        );
        b.add_edge(owner, node, EdgeKind::Contains, BTreeMap::new());
        node
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_item(
        &mut self,
        b: &mut Builder,
        pending: &mut Vec<Pending>,
        at: usize,
        end: usize,
        body: &Body,
        in_fn: Option<u32>,
        mods: &mut Vec<String>,
        pending_attribute: &mut Option<u32>,
    ) -> usize {
        let keyword = &self.text[self.tokens[at].start..self.tokens[at].end];
        match keyword {
            "use" => self.parse_use(b, pending, at, end, body, pending_attribute),
            "mod" => self.parse_mod(b, pending, at, end, body, mods, pending_attribute),
            "fn" => self.parse_fn(b, pending, at, end, body, in_fn, mods, pending_attribute),
            "struct" | "union" => self.parse_struct(b, pending, at, end, body, mods, pending_attribute, keyword == "union"),
            "enum" => self.parse_enum(b, pending, at, end, body, mods, pending_attribute),
            "trait" => self.parse_trait(b, pending, at, end, body, mods, pending_attribute),
            "type" => self.parse_type_alias(b, pending, at, end, body, mods, pending_attribute),
            "const" | "static" => self.parse_const(b, pending, at, end, body, mods, pending_attribute),
            "impl" => self.parse_impl(b, pending, at, end, body, mods, pending_attribute),
            "macro_rules" | "macro" => self.parse_macro(b, pending, at, end, body, mods, pending_attribute),
            "extern" => self.parse_extern(b, pending, at, end, body, mods, pending_attribute),
            _ => {
                mods.clear();
                at + 1
            }
        }
    }

    fn visibility(&self, mods: &[String]) -> String {
        if mods.iter().any(|word| word == "pub") {
            "public".into()
        } else {
            "private".into()
        }
    }

    fn finish_span(&mut self, b: &mut Builder, node: u32, last: usize) {
        let tokens = &self.tokens;
        if let Some(token) = tokens.get(last.saturating_sub(1)) {
            if let Some(entry) = b.nodes.get_mut(node as usize) {
                entry.end_line = token.line;
                entry.end_byte = token.end as u64;
            }
        }
    }

    fn take_pending_attribute(&mut self, b: &mut Builder, pending_attribute: &mut Option<u32>, item: u32) {
        if let Some(attribute) = pending_attribute.take() {
            b.add_edge(attribute, item, EdgeKind::Annotates, BTreeMap::new());
        }
    }

    fn parse_use(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, pending_attribute: &mut Option<u32>) -> usize {
        let mut j = at + 1;
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == ";" {
                break;
            }
            j += 1;
        }
        let semi = j.min(end.saturating_sub(1));
        let text = self.signature_between(at, semi + 1);
        let mut detail = BTreeMap::new();
        detail.insert("granularity".into(), "structural".into());
        let glob = text.contains('*');
        if glob {
            detail.insert("glob".into(), "true".into());
        }
        let node = b.add_node(
            NodeKind::Import,
            &text,
            Some(body.file),
            self.tokens[at].line,
            self.tokens[semi.min(self.tokens.len() - 1)].line,
            self.tokens[at].start as u64,
            self.tokens[semi.min(self.tokens.len() - 1)].end as u64,
            &text,
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        let last_segment = last_import_segment(&self.text[self.tokens[at].start..self.tokens[semi.min(self.tokens.len() - 1)].end]);
        if !last_segment.is_empty() {
            pending.push(Pending::Import { node, last_segment, glob });
        }
        semi + 1
    }

    fn parse_mod(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, _end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let Some(name_token) = self.tokens.get(at + 1) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let mut detail = BTreeMap::new();
        detail.insert("visibility".into(), self.visibility(mods));
        mods.clear();
        let declared = self.tokens.get(at + 2).is_some_and(|token| {
            token.kind == TokKind::Punct && &self.text[token.start..token.end] == ";"
        });
        let node = b.add_node(
            NodeKind::Module,
            &name,
            Some(body.file),
            name_token.line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &format!("mod {name}"),
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        if declared {
            pending.push(Pending::Mod { node, name, current_file: body.file });
            return at + 3;
        }
        // Inline module body.
        let Some(open) = self.tokens.get(at + 2) else { return at + 3 };
        if open.kind != TokKind::Punct || &self.text[open.start..open.end] != "{" {
            return at + 2;
        }
        let close = matching_brace(&self.tokens, &self.text, at + 2);
        let inner = Body { owner: node, file: body.file, owner_type: body.owner_type, method_owner_node: body.method_owner_node };
        if let Some(entry) = b.nodes.get_mut(node as usize) {
            entry.detail.insert("inline".into(), "true".into());
        }
        // The '{' sits at token index at + 2, so the body starts at at + 3.
        self.scan_body(b, pending, at + 3, close, &inner, in_fn_of(body));
        self.finish_span(b, node, close + 1);
        close + 1
    }

    fn parse_fn(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, _in_fn: Option<u32>, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let Some(name_token) = self.tokens.get(at + 1) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let visibility = self.visibility(mods);
        let modifier_text = mods.join(" ");
        mods.clear();
        let is_method = body.owner_type.is_some();
        let kind = if is_method { NodeKind::Method } else { NodeKind::Function };
        let mut detail = BTreeMap::new();
        detail.insert("visibility".into(), visibility);
        if !modifier_text.is_empty() {
            detail.insert("modifiers".into(), modifier_text);
        }
        if let Some(owner_type) = body.owner_type {
            detail.insert("owner_type".into(), owner_type.to_owned());
        }
        detail.insert("granularity".into(), "structural".into());
        let node = b.add_node(
            kind,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &format!("fn {name}"),
            detail,
        );
        // Contains edge: trait methods hang off the trait node; everything
        // else off the enclosing file (impl members get their type edge in
        // the resolution pass).
        let edge_owner = body.method_owner_node.unwrap_or(body.owner);
        b.add_edge(edge_owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        // Impl members (not trait methods) get a second contains edge from
        // their type once the full name index exists.
        if body.owner_type.is_some() && body.method_owner_node.is_none() {
            if let Some(owner_type) = body.owner_type {
                pending.push(Pending::ImplMember { node, owner_type: owner_type.to_owned() });
            }
        }
        // Header extent: from the keyword to the body brace or the semicolon.
        let mut j = at + 2;
        let mut header_end = end;
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" || text == ";" {
                    header_end = j;
                    break;
                }
            }
            j += 1;
        }
        let signature = self.signature_between(at, header_end + 1);
        if let Some(entry) = b.nodes.get_mut(node as usize) {
            entry.signature = signature;
        }
        // Type references in the parameter list and return type.
        self.header_typerefs(b, pending, node, at, header_end, body.file);
        if header_end >= end {
            self.finish_span(b, node, header_end);
            return header_end;
        }
        let open_token = self.tokens[header_end];
        let open_text = &self.text[open_token.start..open_token.end];
        if open_text == ";" {
            self.finish_span(b, node, header_end + 1);
            return header_end + 1;
        }
        // Body. The '{' sits at token index header_end, so the body starts
        // at header_end + 1.
        let close = matching_brace(&self.tokens, &self.text, header_end);
        let inner = Body { owner: body.owner, file: body.file, owner_type: body.owner_type, method_owner_node: body.method_owner_node };
        self.scan_body(b, pending, header_end + 1, close, &inner, Some(node));
        self.finish_span(b, node, close + 1);
        close + 1
    }

    fn header_typerefs(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, owner: u32, at: usize, header_end: usize, file: u32) {
        let mut j = at + 2;
        let mut seen = 0usize;
        while j < header_end && j < self.tokens.len() && seen < 64 {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "(" {
                let close = matching_paren(&self.tokens, &self.text, j);
                self.type_runs(b, pending, owner, j + 1, close.min(header_end), file);
                seen += 1;
                j = close + 1;
                continue;
            }
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "->" {
                let mut k = j + 1;
                while k < header_end {
                    let later = self.tokens[k];
                    if later.kind == TokKind::Ident {
                        let word = &self.text[later.start..later.end];
                        if word == "where" {
                            break;
                        }
                    }
                    if later.kind == TokKind::Punct {
                        let text = &self.text[later.start..later.end];
                        if text == "{" || text == ";" {
                            break;
                        }
                    }
                    k += 1;
                }
                self.type_run(b, pending, owner, j + 1, k, file);
                j = k;
                continue;
            }
            j += 1;
        }
    }

    /// Split a token run on top-level commas and emit a TypeRef for the type
    /// portion of each segment (after the first top-level colon).
    fn type_runs(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, owner: u32, start: usize, end: usize, file: u32) {
        let mut depth = 0i32;
        let mut segment_start = start;
        let mut j = start;
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                match text {
                    "(" | "[" | "{" | "<" => depth += 1,
                    ")" | "]" | "}" | ">" => depth -= 1,
                    "," if depth == 0 => {
                        self.segment_typeref(b, pending, owner, segment_start, j, file);
                        segment_start = j + 1;
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        if segment_start < end {
            self.segment_typeref(b, pending, owner, segment_start, end, file);
        }
    }

    fn segment_typeref(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, owner: u32, start: usize, end: usize, file: u32) {
        let mut colon: Option<usize> = None;
        let mut depth = 0i32;
        for j in start..end {
            let Some(token) = self.tokens.get(j) else { break };
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                match text {
                    "(" | "[" | "{" | "<" => depth += 1,
                    ")" | "]" | "}" | ">" => depth -= 1,
                    ":" if depth == 0 && colon.is_none() => colon = Some(j + 1),
                    _ => {}
                }
            }
        }
        let Some(colon) = colon else { return };
        self.type_run(b, pending, owner, colon, end, file);
    }

    fn type_run(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, owner: u32, start: usize, end: usize, file: u32) {
        let mut j = start;
        while j < end {
            let Some(token) = self.tokens.get(j) else { break };
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "," || text == ";" {
                    break;
                }
            }
            j += 1;
        }
        if j <= start {
            return;
        }
        let first = self.tokens[start];
        let last = self.tokens[j - 1];
        let raw = &self.text[first.start..last.end.min(self.text.len())];
        let Some(base) = base_type_name(raw) else { return };
        let mut detail = BTreeMap::new();
        detail.insert("path".into(), bounded(raw.trim(), TEXT_LIMIT));
        detail.insert("resolution".into(), "pending".into());
        detail.insert("granularity".into(), "structural".into());
        let node = b.add_node(
            NodeKind::TypeRef,
            &base,
            Some(file),
            first.line,
            last.line,
            first.start as u64,
            last.end as u64,
            raw.trim(),
            detail,
        );
        b.add_edge(owner, node, EdgeKind::Contains, BTreeMap::new());
        pending.push(Pending::TypeRef { node, last_segment: base });
    }

    fn parse_struct(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>, is_union: bool) -> usize {
        let Some(name_token) = self.tokens.get(at + 1) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let visibility = self.visibility(mods);
        mods.clear();
        let mut detail = BTreeMap::new();
        detail.insert("type_kind".into(), if is_union { "union".into() } else { "struct".into() });
        detail.insert("visibility".into(), visibility);
        detail.insert("granularity".into(), "structural".into());
        let node = b.add_node(
            NodeKind::Type,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &format!("struct {name}"),
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        // Skip generics, then find the body brace or the terminating ';'.
        let mut j = at + 2;
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "<" {
                j = skip_generics(&self.tokens, &self.text, j);
            }
        }
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" || text == ";" {
                    if text == ";" {
                        self.finish_span(b, node, j + 1);
                        return j + 1;
                    }
                    let close = matching_brace(&self.tokens, &self.text, j);
                    self.struct_body(b, pending, node, j + 1, close, body.file);
                    self.finish_span(b, node, close + 1);
                    return close + 1;
                }
            }
            j += 1;
        }
        self.finish_span(b, node, end);
        end
    }

    fn struct_body(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, owner: u32, start: usize, end: usize, file: u32) {
        let mut item_ok = true;
        let mut j = start;
        let mut field_attribute: Option<u32> = None;
        while j < end {
            let token = self.tokens[j];
            match token.kind {
                TokKind::Punct => {
                    let text = &self.text[token.start..token.end];
                    match text {
                        ";" | "}" | "{" => {
                            item_ok = true;
                            j += 1;
                            continue;
                        }
                        "," => {
                            item_ok = true;
                            j += 1;
                            continue;
                        }
                        "#" => {
                            let (attribute_end, _) = self.attribute_at(j);
                            if let Some(attribute_end) = attribute_end {
                                field_attribute = Some(self.add_attribute(b, j, attribute_end, &Body { owner, file, owner_type: None, method_owner_node: None }, None, false));
                                j = attribute_end;
                                continue;
                            }
                            j += 1;
                            continue;
                        }
                        _ => {
                            item_ok = false;
                            j += 1;
                            continue;
                        }
                    }
                }
                TokKind::Literal => {
                    item_ok = false;
                    j += 1;
                    continue;
                }
                TokKind::Ident => {
                    let word = &self.text[token.start..token.end];
                    if item_ok && (word == "pub" || ITEM_KEYWORDS.contains(&word)) && word != "pub" {
                        // Nested item inside the struct body (rare).
                        item_ok = true;
                        j += 1;
                        continue;
                    }
                    if item_ok && (word == "pub" || is_field_name(word)) {
                        // Field: [pub] name : Type [= default] ,
                        let mut k = j;
                        if word == "pub" {
                            k += 1;
                            // pub(crate) field: skip the visibility group.
                            if let Some(next) = self.tokens.get(k) {
                                if next.kind == TokKind::Punct
                                    && &self.text[next.start..next.end] == "("
                                {
                                    k = matching_paren(&self.tokens, &self.text, k) + 1;
                                }
                            }
                            if let Some(after) = self.tokens.get(k) {
                                if after.kind == TokKind::Ident {
                                    j = k;
                                }
                            }
                        }
                        let Some(name_token) = self.tokens.get(j) else {
                            j += 1;
                            item_ok = false;
                            continue;
                        };
                        let field_name = self.text[name_token.start..name_token.end].to_owned();
                        // Find the colon.
                        let mut colon = None;
                        let mut k = j + 1;
                        while k < end {
                            let later = self.tokens[k];
                            if later.kind == TokKind::Punct {
                                let text = &self.text[later.start..later.end];
                                if text == ":" {
                                    colon = Some(k + 1);
                                    break;
                                }
                                if text == "," || text == "=" || text == ";" {
                                    break;
                                }
                            }
                            k += 1;
                        }
                        let Some(colon) = colon else {
                            j += 1;
                            item_ok = false;
                            continue;
                        };
                        // Type run up to ',' '=' or ';' at depth zero.
                        let mut type_end = colon;
                        let mut depth = 0i32;
                        let mut k = colon;
                        while k < end {
                            let later = self.tokens[k];
                            if later.kind == TokKind::Punct {
                                let text = &self.text[later.start..later.end];
                                match text {
                                    "(" | "[" | "{" | "<" => depth += 1,
                                    ")" | "]" | "}" | ">" => depth -= 1,
                                    "," | "=" | ";" if depth == 0 => {
                                        type_end = k;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            k += 1;
                        }
                        let mut detail = BTreeMap::new();
                        detail.insert("field".into(), "true".into());
                        if word == "pub" {
                            detail.insert("visibility".into(), "public".into());
                        }
                        detail.insert("granularity".into(), "structural".into());
                        let field_node = b.add_node(
                            NodeKind::Field,
                            &field_name,
                            Some(file),
                            name_token.line,
                            name_token.line,
                            name_token.start as u64,
                            name_token.end as u64,
                            &field_name,
                            detail,
                        );
                        b.add_edge(owner, field_node, EdgeKind::Contains, BTreeMap::new());
                        if let Some(attribute) = field_attribute.take() {
                            b.add_edge(attribute, field_node, EdgeKind::Annotates, BTreeMap::new());
                        }
                        self.type_run(b, pending, field_node, colon, type_end, file);
                        j = type_end;
                        item_ok = true;
                        continue;
                    }
                    item_ok = false;
                    j += 1;
                    continue;
                }
            }
        }
    }

    fn parse_enum(&mut self, b: &mut Builder, _pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let Some(name_token) = self.tokens.get(at + 1) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let mut detail = BTreeMap::new();
        detail.insert("type_kind".into(), "enum".into());
        detail.insert("visibility".into(), self.visibility(mods));
        detail.insert("granularity".into(), "structural".into());
        mods.clear();
        let node = b.add_node(
            NodeKind::Type,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &format!("enum {name}"),
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        let mut j = at + 2;
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "<" {
                j = skip_generics(&self.tokens, &self.text, j);
            }
        }
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" {
                    let close = matching_brace(&self.tokens, &self.text, j);
                    self.enum_body(b, node, j + 1, close, body.file);
                    self.finish_span(b, node, close + 1);
                    return close + 1;
                }
                if text == ";" {
                    self.finish_span(b, node, j + 1);
                    return j + 1;
                }
            }
            j += 1;
        }
        self.finish_span(b, node, end);
        end
    }

    fn enum_body(&mut self, b: &mut Builder, owner: u32, start: usize, end: usize, file: u32) {
        let mut item_ok = true;
        let mut j = start;
        while j < end {
            let token = self.tokens[j];
            match token.kind {
                TokKind::Punct => {
                    let text = &self.text[token.start..token.end];
                    if text == "," || text == ";" || text == "}" {
                        item_ok = true;
                    } else {
                        item_ok = false;
                    }
                    j += 1;
                    continue;
                }
                TokKind::Literal => {
                    item_ok = false;
                    j += 1;
                    continue;
                }
                TokKind::Ident => {
                    let word = &self.text[token.start..token.end];
                    if !item_ok || CONTROL_HEADS.contains(&word) {
                        item_ok = false;
                        j += 1;
                        continue;
                    }
                    // Variant: NAME [ ( types ) ] [ = expr ]
                    let mut detail = BTreeMap::new();
                    detail.insert("variant".into(), "true".into());
                    detail.insert("granularity".into(), "structural".into());
                    let variant = b.add_node(
                        NodeKind::Field,
                        word,
                        Some(file),
                        token.line,
                        token.line,
                        token.start as u64,
                        token.end as u64,
                        word,
                        detail,
                    );
                    b.add_edge(owner, variant, EdgeKind::Contains, BTreeMap::new());
                    // Skip the variant body to the next top-level comma.
                    let mut k = j + 1;
                    let mut depth = 0i32;
                    while k < end {
                        let later = self.tokens[k];
                        if later.kind == TokKind::Punct {
                            let text = &self.text[later.start..later.end];
                            match text {
                                "(" | "[" | "{" | "<" => depth += 1,
                                ")" | "]" | "}" | ">" => depth -= 1,
                                "," if depth == 0 => break,
                                _ => {}
                            }
                        }
                        k += 1;
                    }
                    self.finish_span(b, variant, k + 1);
                    j = k;
                    item_ok = true;
                    continue;
                }
            }
        }
    }

    fn parse_trait(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let Some(name_token) = self.tokens.get(at + 1) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let mut detail = BTreeMap::new();
        detail.insert("type_kind".into(), "trait".into());
        detail.insert("visibility".into(), self.visibility(mods));
        detail.insert("granularity".into(), "structural".into());
        mods.clear();
        let node = b.add_node(
            NodeKind::Type,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &format!("trait {name}"),
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        // Superpaths after ':' up to '{' or ';'.
        let mut j = at + 2;
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "<" {
                j = skip_generics(&self.tokens, &self.text, j);
            }
        }
        let mut in_super = false;
        let mut super_start = 0usize;
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == ":" && !in_super {
                    in_super = true;
                    super_start = j + 1;
                    j += 1;
                    continue;
                }
                if in_super && (text == "{" || text == ";") {
                    self.superpath_typerefs(b, pending, node, super_start, j, body.file);
                    break;
                }
            }
            if in_super && token.kind == TokKind::Ident {
                let word = &self.text[token.start..token.end];
                if word == "where" {
                    let mut k = j;
                    while k < end {
                        let later = self.tokens[k];
                        if later.kind == TokKind::Punct && (&self.text[later.start..later.end] == "{" || &self.text[later.start..later.end] == ";") {
                            self.superpath_typerefs(b, pending, node, super_start, k, body.file);
                            break;
                        }
                        k += 1;
                    }
                    break;
                }
            }
            j += 1;
        }
        // Body.
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" {
                    let close = matching_brace(&self.tokens, &self.text, j);
                    let inner = Body { owner: node, file: body.file, owner_type: Some(&name), method_owner_node: Some(node) };
                    self.scan_body(b, pending, j + 1, close, &inner, None);
                    self.finish_span(b, node, close + 1);
                    return close + 1;
                }
                if text == ";" {
                    self.finish_span(b, node, j + 1);
                    return j + 1;
                }
            }
            j += 1;
        }
        self.finish_span(b, node, end);
        end
    }

    fn superpath_typerefs(&mut self, _b: &mut Builder, pending: &mut Vec<Pending>, sub: u32, start: usize, end: usize, file: u32) {
        let mut j = start;
        while j < end {
            let Some(token) = self.tokens.get(j) else { break };
            if token.kind == TokKind::Ident {
                let word = self.text[token.start..token.end].to_owned();
                if !word.starts_with('\'') && !CONTROL_HEADS.contains(&word.as_str()) {
                    pending.push(Pending::TraitSuper { sub, super_name: word });
                }
                // Skip its :: path.
                let mut k = j + 1;
                while k + 1 < end {
                    let separator = self.tokens[k];
                    let ident = self.tokens[k + 1];
                    if separator.kind == TokKind::Punct
                        && &self.text[separator.start..separator.end] == "::"
                        && ident.kind == TokKind::Ident
                    {
                        k += 2;
                    } else {
                        break;
                    }
                }
                j = k;
                continue;
            }
            j += 1;
        }
        let _ = file;
    }

    fn parse_type_alias(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let Some(name_token) = self.tokens.get(at + 1) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let mut detail = BTreeMap::new();
        detail.insert("type_kind".into(), "type_alias".into());
        detail.insert("visibility".into(), self.visibility(mods));
        detail.insert("granularity".into(), "structural".into());
        mods.clear();
        let node = b.add_node(
            NodeKind::Type,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &format!("type {name}"),
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        // Target after '='.
        let mut j = at + 2;
        let mut target = None;
        while j < end {
            let token = self.tokens[j];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "=" {
                    target = Some(j + 1);
                    j += 1;
                    continue;
                }
                if text == ";" {
                    break;
                }
            }
            j += 1;
        }
        if let Some(target) = target {
            let mut stop = target;
            while stop < end {
                let later = self.tokens[stop];
                if later.kind == TokKind::Punct && &self.text[later.start..later.end] == ";" {
                    break;
                }
                stop += 1;
            }
            self.type_run(b, pending, node, target, stop, body.file);
        }
        self.finish_span(b, node, j + 1);
        j + 1
    }

    fn parse_const(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let mut j = at + 1;
        // static mut NAME
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Ident && &self.text[token.start..token.end] == "mut" {
                j += 1;
            }
        }
        let Some(name_token) = self.tokens.get(j) else {
            mods.clear();
            return at + 1;
        };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let mut detail = BTreeMap::new();
        detail.insert("visibility".into(), self.visibility(mods));
        if let Some(owner_type) = body.owner_type {
            detail.insert("owner_type".into(), owner_type.to_owned());
        }
        detail.insert("granularity".into(), "structural".into());
        mods.clear();
        let node = b.add_node(
            NodeKind::Const,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &name,
            detail,
        );
        let edge_owner = if body.method_owner_node.is_some() { body.method_owner_node.unwrap() } else { body.owner };
        b.add_edge(edge_owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        // Impl-block constants get a type contains edge in resolution.
        if body.owner_type.is_some() && body.method_owner_node.is_none() {
            if let Some(owner_type) = body.owner_type {
                pending.push(Pending::ImplMember { node, owner_type: owner_type.to_owned() });
            }
        }
        // Type after ':' and initializer after '='.
        let mut colon = None;
        let mut equals = None;
        let mut k = j + 1;
        while k < end {
            let token = self.tokens[k];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == ":" && colon.is_none() && equals.is_none() {
                    colon = Some(k + 1);
                }
                if text == "=" {
                    equals = Some(k + 1);
                    break;
                }
                if text == ";" {
                    break;
                }
            }
            k += 1;
        }
        if let Some(colon) = colon {
            let stop = equals.unwrap_or(k);
            self.type_run(b, pending, node, colon, stop, body.file);
        }
        if let Some(equals) = equals {
            let mut stop = equals;
            while stop < end {
                let later = self.tokens[stop];
                if later.kind == TokKind::Punct && &self.text[later.start..later.end] == ";" {
                    break;
                }
                stop += 1;
            }
            let signature = self.signature_between(equals, stop.min(end));
            if let Some(entry) = b.nodes.get_mut(node as usize) {
                entry.signature = format!("{name} = {signature}");
            }
            // Initializer call sites.
            let inner = Body { owner: node, file: body.file, owner_type: None, method_owner_node: None };
            self.scan_body(b, pending, equals, stop.min(end), &inner, Some(node));
        } else {
            let signature = self.signature_between(at, k + 1);
            if let Some(entry) = b.nodes.get_mut(node as usize) {
                entry.signature = signature;
            }
        }
        self.finish_span(b, node, k + 1);
        k + 1
    }

    fn parse_impl(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, _pending_attribute: &mut Option<u32>) -> usize {
        mods.clear();
        // Skip generics.
        let mut j = at + 1;
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "<" {
                j = skip_generics(&self.tokens, &self.text, j);
            }
        }
        // Collect path segments until 'for', '{', ';' or 'where'.
        let mut segments: Vec<String> = Vec::new();
        let mut trait_segments: Option<Vec<String>> = None;
        let mut saw_for = false;
        while j < end {
            let Some(token) = self.tokens.get(j) else { break };
            if token.kind == TokKind::Ident {
                let word = self.text[token.start..token.end].to_owned();
                if word == "for" && !saw_for {
                    saw_for = true;
                    trait_segments = Some(segments.clone());
                    segments.clear();
                    j += 1;
                    continue;
                }
                if word == "where" {
                    break;
                }
                segments.push(word);
                j += 1;
                // Consume an immediately following :: path.
                while j + 1 < end {
                    let separator = self.tokens[j];
                    let ident = self.tokens[j + 1];
                    if separator.kind == TokKind::Punct
                        && &self.text[separator.start..separator.end] == "::"
                        && ident.kind == TokKind::Ident
                    {
                        segments.push(self.text[ident.start..ident.end].to_owned());
                        j += 2;
                    } else {
                        break;
                    }
                }
                continue;
            }
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" || text == ";" {
                    break;
                }
            }
            j += 1;
        }
        let target = segments.last().cloned().unwrap_or_default();
        let trait_name = trait_segments.as_ref().and_then(|list| list.last().cloned());
        if !target.is_empty() {
            if let Some(trait_name) = &trait_name {
                pending.push(Pending::ImplTrait { target: target.clone(), trait_name: trait_name.clone(), lexical: false });
            }
        }
        // Body.
        while j < end {
            let Some(token) = self.tokens.get(j) else { break };
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" {
                    let close = matching_brace(&self.tokens, &self.text, j);
                    let inner = Body { owner: body.owner, file: body.file, owner_type: Some(&target), method_owner_node: None };
                    self.scan_body(b, pending, j + 1, close, &inner, None);
                    return close + 1;
                }
            }
            j += 1;
        }
        j
    }

    fn parse_macro(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        mods.clear();
        let mut j = at + 1;
        // macro_rules ! NAME
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Punct && &self.text[token.start..token.end] == "!" {
                j += 1;
            }
        }
        let Some(name_token) = self.tokens.get(j) else { return at + 1 };
        let name = self.text[name_token.start..name_token.end].to_owned();
        let mut detail = BTreeMap::new();
        detail.insert("style".into(), if keyword_is_macro_rules(&self.text[self.tokens[at].start..self.tokens[at].end]) { "rules".into() } else { "declared".into() });
        detail.insert("granularity".into(), "structural".into());
        let node = b.add_node(
            NodeKind::Macro,
            &name,
            Some(body.file),
            self.tokens[at].line,
            name_token.line,
            self.tokens[at].start as u64,
            name_token.end as u64,
            &name,
            detail,
        );
        b.add_edge(body.owner, node, EdgeKind::Contains, BTreeMap::new());
        self.take_pending_attribute(b, pending_attribute, node);
        let mut k = j + 1;
        while k < end {
            let token = self.tokens[k];
            if token.kind == TokKind::Punct {
                let text = &self.text[token.start..token.end];
                if text == "{" {
                    let close = matching_brace(&self.tokens, &self.text, k);
                    let inner = Body { owner: node, file: body.file, owner_type: None, method_owner_node: None };
                    self.scan_body(b, pending, k + 1, close, &inner, Some(node));
                    self.finish_span(b, node, close + 1);
                    return close + 1;
                }
            }
            k += 1;
        }
        self.finish_span(b, node, k);
        k
    }

    fn parse_extern(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, end: usize, body: &Body, mods: &mut Vec<String>, pending_attribute: &mut Option<u32>) -> usize {
        let mut j = at + 1;
        if let Some(token) = self.tokens.get(j) {
            if token.kind == TokKind::Literal {
                j += 1;
            }
        }
        if let Some(token) = self.tokens.get(j) {
            let text = &self.text[token.start..token.end];
            if token.kind == TokKind::Punct && text == "{" {
                mods.push("extern".into());
                let close = matching_brace(&self.tokens, &self.text, j);
                let inner = Body { owner: body.owner, file: body.file, owner_type: body.owner_type, method_owner_node: body.method_owner_node };
                self.scan_body(b, pending, j + 1, close, &inner, in_fn_of(body));
                return close + 1;
            }
            if token.kind == TokKind::Ident && text == "fn" {
                mods.push("extern".into());
                return self.parse_fn(b, pending, j, end, body, in_fn_of(body), mods, pending_attribute);
            }
        }
        mods.clear();
        j
    }
}

fn in_fn_of(_body: &Body) -> Option<u32> {
    None
}

fn keyword_is_macro_rules(word: &str) -> bool {
    word == "macro_rules"
}

fn is_field_name(word: &str) -> bool {
    !word.is_empty()
        && word.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn last_import_segment(text: &str) -> String {
    // The leaf path component of a use statement. Globs resolve to the
    // segment before '*'; an "as" alias resolves to the name it aliases;
    // "self" resolves to the enclosing segment.
    let head = match text.find('*') {
        Some(index) => text[..index].trim_end().to_owned(),
        None => text.to_owned(),
    };
    let head = head.trim_start_matches("use").trim().to_owned();
    let mut runs: Vec<String> = Vec::new();
    let mut run = String::new();
    for character in head.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            run.push(character);
        } else if !run.is_empty() {
            runs.push(std::mem::take(&mut run));
        }
    }
    if !run.is_empty() {
        runs.push(run);
    }
    if let Some(position) = runs.iter().position(|word| word == "as") {
        runs.truncate(position);
    }
    runs.retain(|word| word != "self");
    runs.last().cloned().unwrap_or_default()
}

fn base_type_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("fn(") || trimmed.starts_with("for<") || trimmed.contains("Fn(") {
        return None;
    }
    // Strip a balanced generic argument list from the first '<'.
    let mut base = trimmed.to_owned();
    if let Some(open) = base.find('<') {
        let bytes: Vec<char> = base.chars().collect();
        let mut depth = 0i32;
        let mut close = None;
        for (index, c) in bytes.iter().enumerate().skip(open) {
            if *c == '<' {
                depth += 1;
            } else if *c == '>' {
                depth -= 1;
                if depth == 0 {
                    close = Some(index);
                    break;
                }
            }
        }
        if let Some(close) = close {
            base = format!("{}{}", &base[..open], &base[close + 1..]);
        } else {
            base = base[..open].to_owned();
        }
    }
    // "impl Iterator" and "dyn Error" name the word after the modifier.
    let chosen = base
        .split_whitespace()
        .find(|word| *word != "impl" && *word != "dyn")
        .unwrap_or_else(|| base.trim());
    let leaf = chosen.rsplit([':', '.']).next().unwrap_or(chosen);
    let cleaned: String = leaf
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn bounded(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn matching_paren(tokens: &[Token], text: &str, open: usize) -> usize {
    // tokens[open] is '('. Returns the index of the matching ')'.
    let mut depth = 0usize;
    let mut j = open;
    while j < tokens.len() {
        let token = tokens[j];
        if token.kind == TokKind::Punct {
            let punct = &text[token.start..token.end];
            if punct == "(" {
                depth += 1;
            } else if punct == ")" {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
        }
        j += 1;
    }
    tokens.len().saturating_sub(1)
}

fn matching_brace(tokens: &[Token], text: &str, open: usize) -> usize {
    // tokens[open] is '{'. Returns the index of the matching '}'.
    let mut depth = 0usize;
    let mut j = open;
    while j < tokens.len() {
        let token = tokens[j];
        if token.kind == TokKind::Punct {
            let punct = &text[token.start..token.end];
            if punct == "{" {
                depth += 1;
            } else if punct == "}" {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
        }
        j += 1;
    }
    tokens.len().saturating_sub(1)
}

fn skip_generics(tokens: &[Token], text: &str, open: usize) -> usize {
    // tokens[open] is '<'. Returns the index past the matching '>'.
    let mut depth = 0usize;
    let mut j = open;
    while j < tokens.len() {
        let token = tokens[j];
        if token.kind == TokKind::Punct {
            let punct = &text[token.start..token.end];
            if punct == "<" {
                depth += 1;
            } else if punct == ">" {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
        }
        j += 1;
    }
    tokens.len()
}