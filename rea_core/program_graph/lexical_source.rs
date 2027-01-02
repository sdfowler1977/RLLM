//! Lexical source frontend: every non-Rust language routed by this build.
//! Comment- and string-stripped word scan with honest, graded extraction:
//! definitions, class/interface/protocol scopes, members, imports,
//! preprocessor macros, decorators/annotations, call expressions and
//! superclass relations. Every emitted fact carries
//! detail.confidence = "lexical" and coarse spans (definition line to the
//! next definition). Nothing is guessed silently: what the scan cannot
//! establish stays visible as unresolved.
use super::model::{Builder, EdgeKind, NodeKind};
use super::rust_source::{line_at, line_starts, Pending};
use std::collections::BTreeMap;

const TEXT_LIMIT: usize = 300;

#[derive(Clone, Copy, PartialEq)]
enum Language {
    CFamily,
    Jvm,
    JsFamily,
    Python,
    Go,
    Ruby,
    Php,
    CSharp,
    Swift,
    ObjC,
}

fn language_of(language: &str) -> Language {
    match language {
        "c-family" => Language::CFamily,
        "jvm-source" => Language::Jvm,
        "javascript-family" => Language::JsFamily,
        "python" => Language::Python,
        "go" => Language::Go,
        "ruby" => Language::Ruby,
        "php" => Language::Php,
        "c-sharp" => Language::CSharp,
        "swift" => Language::Swift,
        "objective-c" => Language::ObjC,
        _ => Language::CFamily,
    }
}

/// Words never treated as call heads.
const EXCLUDED_CALL_HEADS: &[&str] = &[
    "if", "elif", "for", "while", "switch", "case", "default", "catch", "except", "rescue",
    "ensure", "match", "return", "do", "else", "break", "continue", "goto", "try", "finally",
    "with", "as", "in", "is", "not", "and", "or", "void", "null", "nil", "true", "false",
    "self", "this", "throw", "raises", "sizeof", "alignof", "typeof", "instanceof", "await",
    "yield", "lambda", "delete", "new", "operator", "noexcept", "throws", "defer", "go",
    "select", "require", "import", "include", "using", "from", "extends", "implements",
    "package", "typedef", "template", "friend", "explicit", "implicit", "inline", "virtual",
    "extern", "static", "abstract", "final", "synchronized", "native", "override", "open",
    "sealed", "partial", "readonly", "volatile", "mut", "ref", "dyn", "impl", "struct", "enum",
    "trait", "type", "const", "mod", "use", "pub", "macro", "where", "let", "var", "val", "def",
    "fn", "func", "fun", "function", "subroutine", "when", "unless", "until", "then", "elseif",
    "endif", "ifdef", "ifndef", "pragma", "error", "warning", "assert", "public", "private",
    "protected", "internal", "companion", "suspend", "inline", "reified", "crossinline",
    "noinline", "operator", "infix", "external", "lateinit", "inner", "data", "value",
];

/// Idents skipped between a definition keyword and the definition name.
const SKIPPED_NAME_PREFIXES: &[&str] = &[
    "auto", "inline", "virtual", "static", "extern", "async", "unsafe", "abstract", "final",
    "synchronized", "native", "open", "override", "mut", "ref", "readonly", "sealed", "partial",
    "volatile", "const", "unsigned", "signed", "public", "private", "protected", "internal",
    "export", "declare", "global", "shared", "companion", "data", "value", "suspend", "let",
    "var", "val", "operator",
];

/// Type words that never name a constant.
const TYPE_WORDS: &[&str] = &[
    "void", "int", "char", "float", "double", "long", "short", "bool", "boolean", "byte", "word",
    "dword", "qword", "auto", "var", "val", "string", "String", "size_t", "ssize_t", "wchar_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "uintptr_t", "intptr_t", "float_t", "double_t", "char16_t", "char32_t", "char8_t",
];

const DEFINITION_KEYWORDS: &[&str] = &["fn", "function", "func", "fun", "def", "subroutine"];

const INTERFACE_LIKE: &[&str] = &["interface", "protocol", "trait"];

#[derive(Clone, Copy, PartialEq)]
enum ScopeRole {
    Def,
    Class,
    Objc,
}

struct Scope {
    node: u32,
    depth: usize,
    role: ScopeRole,
    name: String,
    interface_like: bool,
}

pub fn extract(text: &str, file: u32, file_node: u32, language: &str, b: &mut Builder, pending: &mut Vec<Pending>) {
    let lang = language_of(language);
    let cleaned = clean(text, lang);
    let starts = line_starts(text);
    import_pass(text, &cleaned, lang, file, file_node, b, pending);
    let mut scan = Scan {
        text,
        cleaned: &cleaned,
        starts: &starts,
        lang,
        file,
        file_node,
        brace_depth: 0,
        scopes: Vec::new(),
        pending_body: None,
        pending_class: None,
        pending_attribute: None,
        suppress_name_end: None,
        prev_def: None,
        names: BTreeMap::new(),
        objc_scope_names: Vec::new(),
    };
    scan.run(b, pending);
    scan.close_last_def(b);
}

/// Replace comments and string/char literals with spaces, preserving every
/// byte offset and newline so spans stay aligned with the original text.
fn clean(text: &str, lang: Language) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    let hash_comments = matches!(lang, Language::Python | Language::Ruby | Language::Php);
    let line_comments = !matches!(lang, Language::Python | Language::Ruby);
    while i < bytes.len() {
        let c = bytes[i];
        if line_comments && c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                out[i] = b' ';
                i += 1;
            }
            if i + 1 < bytes.len() {
                out[i] = b' ';
                out[i + 1] = b' ';
                i += 2;
            }
            continue;
        }
        if hash_comments && c == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if c == b'"' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                i = triple_quote(&mut out, bytes, i, b'"');
                continue;
            }
            i = quoted(&mut out, bytes, i, b'"');
            continue;
        }
        if c == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\'' {
                i = triple_quote(&mut out, bytes, i, b'\'');
                continue;
            }
            i = quoted(&mut out, bytes, i, b'\'');
            continue;
        }
        if c == b'`' {
            i = template(&mut out, bytes, i);
            continue;
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn quoted(out: &mut Vec<u8>, bytes: &[u8], mut i: usize, quote: u8) -> usize {
    out[i] = b' ';
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            out[i] = b' ';
            if i + 1 < bytes.len() {
                out[i + 1] = b' ';
            }
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            out[i] = b' ';
            return i + 1;
        }
        if bytes[i] != b'\n' {
            out[i] = b' ';
        }
        i += 1;
    }
    i
}

fn triple_quote(out: &mut Vec<u8>, bytes: &[u8], mut i: usize, quote: u8) -> usize {
    out[i] = b' ';
    out[i + 1] = b' ';
    out[i + 2] = b' ';
    i += 3;
    while i + 2 < bytes.len() {
        if bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote {
            out[i] = b' ';
            out[i + 1] = b' ';
            out[i + 2] = b' ';
            return i + 3;
        }
        if bytes[i] != b'\n' {
            out[i] = b' ';
        }
        i += 1;
    }
    i
}

fn template(out: &mut Vec<u8>, bytes: &[u8], mut i: usize) -> usize {
    // Backtick template literal with ${...} interpolation nesting.
    out[i] = b' ';
    i += 1;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            out[i] = b' ';
            if i + 1 < bytes.len() {
                out[i + 1] = b' ';
            }
            i += 2;
            continue;
        }
        if brace_depth == 0 && c == b'`' {
            out[i] = b' ';
            return i + 1;
        }
        if brace_depth == 0 && c == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            brace_depth = 1;
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            continue;
        }
        if brace_depth > 0 {
            if c == b'{' {
                brace_depth += 1;
            } else if c == b'}' {
                brace_depth -= 1;
            } else if c != b'\n' {
                out[i] = b' ';
            }
            i += 1;
            continue;
        }
        if c != b'\n' {
            out[i] = b' ';
        }
        i += 1;
    }
    i
}

/// Line-based import capture. The cleaned text decides whether a line is
/// real code (a comment or string body cleans to blank); the original text
/// supplies the captured import text.
fn import_pass(
    text: &str,
    cleaned: &str,
    lang: Language,
    file: u32,
    file_node: u32,
    b: &mut Builder,
    pending: &mut Vec<Pending>,
) {
    let cleaned_lines: Vec<&str> = cleaned.split('\n').collect();
    let original_lines: Vec<&str> = text.split('\n').collect();
    let mut j = 0usize;
    while j < cleaned_lines.len() {
        let cleaned_line = cleaned_lines[j].trim();
        if cleaned_line.is_empty() {
            j += 1;
            continue;
        }
        // Go block imports: import ( ... )
        if matches!(lang, Language::Go) && cleaned_line.starts_with("import") && cleaned_line.contains('(') {
            let mut k = j + 1;
            while k < original_lines.len() {
                let line = original_lines[k].trim();
                if line.starts_with(')') {
                    break;
                }
                if let Some(segment) = line.split('"').nth(1).and_then(|value| value.split('"').next()) {
                    if !segment.is_empty() {
                        add_import(b, pending, file, file_node, k + 1, segment, false);
                    }
                }
                k += 1;
            }
            j = k + 1;
            continue;
        }
        if let Some(keyword) = import_keyword(cleaned_line) {
            let original = original_lines.get(j).copied().unwrap_or(cleaned_line);
            let captured = bounded(original.trim(), TEXT_LIMIT).to_owned();
            // C# "using var x = ..." and "using (...)" are not imports.
            if keyword == "using" {
                let tail = captured.trim_start_matches("using").trim_start();
                if tail.starts_with("var ") || tail.starts_with('(') {
                    j += 1;
                    continue;
                }
            }
            let glob = captured.contains("import *") || captured.contains("::*") || captured.ends_with('*');
            if let Some(segment) = import_segment(&captured, keyword) {
                add_import(b, pending, file, file_node, j + 1, &segment, glob);
            }
        }
        j += 1;
    }
}

fn import_keyword(cleaned_line: &str) -> Option<&'static str> {
    for keyword in ["#include", "import", "require", "using", "from", "include"] {
        if let Some(rest) = cleaned_line.strip_prefix(keyword) {
            let first = rest.chars().next();
            if first.is_none() || first == Some(' ') || first == Some('\t') || first == Some('(') || first == Some('"') || first == Some('\'') {
                return Some(keyword);
            }
        }
    }
    if cleaned_line.starts_with("use ") || cleaned_line.starts_with("use\t") {
        return Some("use");
    }
    None
}

/// The path-like component of an import line to resolve against file stems.
fn import_segment(captured: &str, keyword: &str) -> Option<String> {
    let text = captured.trim_start_matches(keyword).trim();
    if text.is_empty() {
        return None;
    }
    if keyword == "#include" {
        let inner = text
            .strip_prefix('<')
            .and_then(|value| value.split('>').next())
            .or_else(|| text.split('"').nth(1))
            .unwrap_or(text);
        let base = inner.rsplit(['/', '\\']).next().unwrap_or(inner);
        let stem = base.split('.').next().unwrap_or(base);
        let cleaned: String = stem.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        return if cleaned.is_empty() { None } else { Some(cleaned) };
    }
    // Python "from x.y import z" resolves z (or the module when globbing).
    if keyword == "from" {
        let parts: Vec<&str> = text.split("import").collect();
        let head = parts.first().copied().unwrap_or(text);
        let tail = parts.get(1).copied().unwrap_or("");
        let candidate = if tail.trim().starts_with('*') { head } else { tail };
        return last_identifier(candidate);
    }
    last_identifier(text)
}

fn last_identifier(text: &str) -> Option<String> {
    let mut runs: Vec<String> = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            current.push(c);
        } else if !current.is_empty() {
            runs.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        runs.push(current);
    }
    let filtered: Vec<String> = runs
        .into_iter()
        .filter(|run| {
            !matches!(
                run.to_ascii_lowercase().as_str(),
                "from" | "import" | "require" | "using" | "use" | "include" | "as" | "std" | "static"
            )
        })
        .collect();
    // "x as y" resolves x, not the alias.
    let alias = filtered.windows(2).position(|pair| pair[1].eq_ignore_ascii_case("as"));
    let chosen = match alias {
        Some(index) => filtered.get(index)?.clone(),
        None => filtered.last()?.clone(),
    };
    if chosen.is_empty() {
        None
    } else {
        Some(chosen)
    }
}

fn add_import(b: &mut Builder, pending: &mut Vec<Pending>, file: u32, file_node: u32, line: usize, segment: &str, glob: bool) {
    let mut detail = BTreeMap::new();
    detail.insert("confidence".into(), "lexical".into());
    detail.insert("granularity".into(), "lexical".into());
    if glob {
        detail.insert("glob".into(), "true".into());
    }
    let node = b.add_node(NodeKind::Import, segment, Some(file), line as u32, line as u32, 0, 0, segment, detail);
    b.add_edge(file_node, node, EdgeKind::Contains, BTreeMap::new());
    pending.push(Pending::Import { node, last_segment: segment.to_owned(), glob });
}

struct Scan<'a> {
    text: &'a str,
    cleaned: &'a str,
    starts: &'a [u64],
    lang: Language,
    file: u32,
    file_node: u32,
    brace_depth: usize,
    scopes: Vec<Scope>,
    pending_body: Option<u32>,
    pending_class: Option<u32>,
    pending_attribute: Option<u32>,
    suppress_name_end: Option<usize>,
    prev_def: Option<(u32, u32)>,
    names: BTreeMap<String, Vec<u32>>,
    objc_scope_names: Vec<String>,
}

impl<'a> Scan<'a> {
    fn line_at(&self, offset: usize) -> u32 {
        line_at(self.starts, offset)
    }

    fn close_last_def(&mut self, b: &mut Builder) {
        if let Some((node, start)) = self.prev_def.take() {
            let end_line = self.line_at(self.cleaned.len());
            if let Some(entry) = b.nodes.get_mut(node as usize) {
                entry.end_line = end_line.max(start);
            }
        }
    }

    fn note_def(&mut self, b: &mut Builder, node: u32, line: u32) {
        if let Some((previous, start)) = self.prev_def.take() {
            if let Some(entry) = b.nodes.get_mut(previous as usize) {
                entry.end_line = start.max(line.saturating_sub(1));
            }
        }
        self.prev_def = Some((node, line));
    }

    fn register_name(&mut self, name: &str, node: u32) {
        self.names.entry(name.to_owned()).or_default().push(node);
    }

    fn node_is_type(&self, node: u32) -> bool {
        self.names.iter().any(|(_, list)| list.contains(&node))
    }

    fn owner_for_callsite(&self) -> u32 {
        for scope in self.scopes.iter().rev() {
            if scope.role == ScopeRole::Def {
                return scope.node;
            }
        }
        for scope in self.scopes.iter().rev() {
            if scope.role == ScopeRole::Class || scope.role == ScopeRole::Objc {
                return scope.node;
            }
        }
        self.file_node
    }

    fn innermost_scope(&self) -> Option<&Scope> {
        self.scopes.iter().rev().find(|scope| scope.role == ScopeRole::Class || scope.role == ScopeRole::Objc)
    }

    fn innermost_scope_name(&self) -> Option<String> {
        self.innermost_scope().map(|scope| scope.name.clone())
    }

    /// Read the next identifier, returning (text, start, end).
    fn word_at(&self, mut i: usize) -> Option<(String, usize, usize)> {
        let bytes = self.cleaned.as_bytes();
        while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            return None;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        Some((self.cleaned[start..i].to_owned(), start, i))
    }

    fn at_word(&self, i: usize, word: &str) -> bool {
        let bytes = self.cleaned.as_bytes();
        self.cleaned[i..].starts_with(word)
            && (i + word.len() >= bytes.len() || !(bytes[i + word.len()] as char).is_ascii_alphanumeric())
    }

    /// Position of the next non-whitespace byte, if any.
    fn next_meaningful(&self, mut i: usize) -> Option<usize> {
        let bytes = self.cleaned.as_bytes();
        while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() {
            Some(i)
        } else {
            None
        }
    }

    fn matching_paren(&self, open: usize) -> Option<usize> {
        let bytes = self.cleaned.as_bytes();
        let mut depth = 0usize;
        let mut i = open;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// After a parameter list: skip signature modifiers, then report the
    /// position of '{', ';' or '=' (or None).
    fn after_paren_signature(&self, close: usize) -> Option<usize> {
        let bytes = self.cleaned.as_bytes();
        let mut i = close + 1;
        for _ in 0..16 {
            let Some(next) = self.next_meaningful(i) else { return None };
            let byte = bytes[next];
            if byte == b'{' || byte == b';' || byte == b'=' {
                return Some(next);
            }
            if byte.is_ascii_alphabetic() || byte == b'_' {
                let (word, _, after) = self.word_at(next)?;
                if matches!(word.as_str(), "const" | "noexcept" | "throws" | "override" | "synchronized" | "final" | "inline" | "async" | "rethrows") {
                    i = after;
                    continue;
                }
                return None;
            }
            return None;
        }
        None
    }

    fn add_callsite(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, callee: &str, constructor: bool) {
        let line = self.line_at(at);
        let owner = self.owner_for_callsite();
        let mut detail = BTreeMap::new();
        detail.insert("confidence".into(), "lexical".into());
        detail.insert("granularity".into(), "lexical".into());
        detail.insert("call_kind".into(), if constructor { "constructor" } else { "call" }.into());
        detail.insert("resolution".into(), "pending".into());
        let node = b.add_node(NodeKind::CallSite, callee, Some(self.file), line, line, at as u64, at as u64, callee, detail);
        b.add_edge(owner, node, EdgeKind::Contains, BTreeMap::new());
        pending.push(Pending::CallSite { node, callee: callee.to_owned(), macro_call: false });
    }

    fn add_attribute(&mut self, b: &mut Builder, at: usize, text: &str) -> u32 {
        let line = self.line_at(at);
        let owner = self.owner_for_callsite();
        let mut detail = BTreeMap::new();
        detail.insert("confidence".into(), "lexical".into());
        detail.insert("text".into(), text.to_owned());
        let name = text.trim_start_matches(['@', '[']).trim_end_matches(']').to_owned();
        let node = b.add_node(NodeKind::Attribute, &name, Some(self.file), line, line, at as u64, at as u64, text, detail);
        b.add_edge(owner, node, EdgeKind::Contains, BTreeMap::new());
        node
    }

    fn attach_pending_attribute(&mut self, b: &mut Builder, item: u32) {
        if let Some(attribute) = self.pending_attribute.take() {
            b.add_edge(attribute, item, EdgeKind::Annotates, BTreeMap::new());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_definition(
        &mut self,
        b: &mut Builder,
        pending: &mut Vec<Pending>,
        kind: NodeKind,
        name: &str,
        name_at: usize,
        type_kind: Option<&str>,
        signature: &str,
    ) -> u32 {
        let line = self.line_at(name_at);
        let mut detail = BTreeMap::new();
        detail.insert("confidence".into(), "lexical".into());
        detail.insert("granularity".into(), "lexical".into());
        detail.insert("span".into(), "coarse".into());
        if let Some(type_kind) = type_kind {
            detail.insert("type_kind".into(), type_kind.to_owned());
        }
        let owner_type = self.innermost_scope_name();
        let member = owner_type.is_some() && kind == NodeKind::Function;
        if member {
            if let Some(owner_type) = &owner_type {
                detail.insert("owner_type".into(), owner_type.clone());
            }
        }
        let node_kind = if member { NodeKind::Method } else { kind };
        let node = b.add_node(node_kind, name, Some(self.file), line, line, name_at as u64, name_at as u64, signature, detail);
        // Containment: a known same-file scope owns its members; otherwise the
        // file does, and the resolution pass wires the type edge.
        let mut owned = false;
        if member {
            if let Some(scope) = self.innermost_scope() {
                if scope.node != 0 && scope.node != node {
                    b.add_edge(scope.node, node, EdgeKind::Contains, BTreeMap::new());
                    owned = true;
                }
            }
        }
        if !owned {
            b.add_edge(self.file_node, node, EdgeKind::Contains, BTreeMap::new());
        }
        if member {
            if let Some(owner_type) = self.innermost_scope_name() {
                pending.push(Pending::ImplMember { node, owner_type });
            }
        }
        self.attach_pending_attribute(b, node);
        self.register_name(name, node);
        self.note_def(b, node, line);
        self.suppress_name_end = Some(name_at + name.len());
        node
    }

    fn run(&mut self, b: &mut Builder, pending: &mut Vec<Pending>) {
        let bytes = self.cleaned.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let c = bytes[i];
            let ch = c as char;
            if ch.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            match c {
                b'#' => {
                    i = self.preprocessor_line(b, i);
                    continue;
                }
                b'@' => {
                    i = self.at_directive(b, pending, i);
                    continue;
                }
                b'{' => {
                    self.brace_depth += 1;
                    if let Some(node) = self.pending_class.take() {
                        let name = self.name_of(node);
                        let interface_like = self
                            .type_kind_of(b, node)
                            .is_some_and(|kind| INTERFACE_LIKE.contains(&kind.as_str()));
                        self.scopes.push(Scope { node, depth: self.brace_depth, role: ScopeRole::Class, name, interface_like });
                    } else if let Some(node) = self.pending_body.take() {
                        let name = self.name_of(node);
                        self.scopes.push(Scope { node, depth: self.brace_depth, role: ScopeRole::Def, name, interface_like: false });
                    }
                    i += 1;
                    continue;
                }
                b'}' => {
                    self.brace_depth = self.brace_depth.saturating_sub(1);
                    while self.scopes.last().is_some_and(|scope| scope.depth > self.brace_depth) {
                        self.scopes.pop();
                    }
                    i += 1;
                    continue;
                }
                b';' => {
                    // A declaration ends any pending body expectation.
                    self.pending_body = None;
                    i += 1;
                    continue;
                }
                b'-' | b'+' => {
                    if matches!(self.lang, Language::ObjC) && self.objc_method_line(i) {
                        i = self.objc_method(b, pending, i);
                        continue;
                    }
                    i += 1;
                    continue;
                }
                b'[' => {
                    if matches!(self.lang, Language::CSharp) {
                        if let Some(next) = self.csharp_attribute(b, i) {
                            i = next;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                _ => {}
            }
            if ch.is_ascii_alphabetic() || ch == '_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &self.cleaned[start..i];
                i = self.ident(b, pending, start, word, i);
                continue;
            }
            i += 1;
        }
    }

    fn name_of(&self, node: u32) -> String {
        self.names
            .iter()
            .find_map(|(name, list)| list.contains(&node).then(|| name.clone()))
            .unwrap_or_default()
    }

    fn type_kind_of(&self, b: &Builder, node: u32) -> Option<String> {
        // The emitted node's type_kind detail, read back from the builder.
        b.nodes
            .get(node as usize)
            .and_then(|entry| entry.detail.get("type_kind").cloned())
    }

    fn preprocessor_line(&mut self, b: &mut Builder, at: usize) -> usize {
        let mut i = at + 1;
        let Some((word, _, next)) = self.word_at(i) else { return i };
        i = next;
        if word == "define" {
            if let Some((name, _, _)) = self.word_at(i) {
                let line = self.line_at(at);
                let mut detail = BTreeMap::new();
                detail.insert("confidence".into(), "lexical".into());
                detail.insert("style".into(), "preprocessor".into());
                let node = b.add_node(
                    NodeKind::Macro,
                    &name,
                    Some(self.file),
                    line,
                    line,
                    at as u64,
                    at as u64,
                    &format!("#define {name}"),
                    detail,
                );
                b.add_edge(self.file_node, node, EdgeKind::Contains, BTreeMap::new());
                self.attach_pending_attribute(b, node);
                self.note_def(b, node, line);
            }
        }
        while i < self.cleaned.len() && self.cleaned.as_bytes()[i] != b'\n' {
            i += 1;
        }
        i
    }

    fn at_directive(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize) -> usize {
        let i = at + 1;
        let Some((word, _, after)) = self.word_at(i) else { return i };
        match word.as_str() {
            "interface" | "protocol" => {
                // "@protocol(Name)" forward declaration carries no name here.
                if word == "protocol" {
                    if let Some(next) = self.next_meaningful(after) {
                        if self.cleaned.as_bytes()[next] == b'(' {
                            let mut depth = 0usize;
                            let mut k = next;
                            while k < self.cleaned.len() {
                                let byte = self.cleaned.as_bytes()[k];
                                if byte == b'(' {
                                    depth += 1;
                                } else if byte == b')' {
                                    depth -= 1;
                                    if depth == 0 {
                                        return k + 1;
                                    }
                                }
                                k += 1;
                            }
                            return k;
                        }
                    }
                }
                let (name, name_at, name_end) = match self.word_at(after) {
                    Some(value) => value,
                    None => return after,
                };
                let type_kind = if word == "protocol" { "protocol" } else { "class" };
                let node = self.emit_definition(
                    b,
                    pending,
                    NodeKind::Type,
                    &name,
                    name_at,
                    Some(type_kind),
                    &format!("@{word} {name}"),
                );
                self.scopes.push(Scope { node, depth: usize::MAX, role: ScopeRole::Objc, name: name.clone(), interface_like: word == "protocol" });
                self.objc_scope_names.push(name.clone());
                if let Some(super_name) = self.superclass_after(name_end) {
                    pending.push(Pending::ImplTrait { target: name, trait_name: super_name, lexical: true });
                }
                return name_end;
            }
            "implementation" => {
                let (name, _, name_end) = match self.word_at(after) {
                    Some(value) => value,
                    None => return after,
                };
                let node = self
                    .names
                    .get(&name)
                    .and_then(|list| list.last().copied())
                    .filter(|node| self.node_is_type(*node))
                    .unwrap_or(0);
                self.scopes.push(Scope { node, depth: usize::MAX, role: ScopeRole::Objc, name: name.clone(), interface_like: false });
                self.objc_scope_names.push(name);
                return name_end;
            }
            "end" => {
                if let Some(index) = self.scopes.iter().rposition(|scope| scope.role == ScopeRole::Objc) {
                    self.scopes.remove(index);
                    self.objc_scope_names.pop();
                }
                return after;
            }
            _ => {}
        }
        // C# "@class"-style verbatim identifiers are not attributes.
        if matches!(self.lang, Language::CSharp) && is_csharp_keyword(&word) {
            return after;
        }
        let text = format!("@{word}");
        let node = self.add_attribute(b, at, &text);
        self.pending_attribute = Some(node);
        after
    }

    /// Scan a bounded window after an ObjC interface/implementation name for
    /// a ": Super" superclass.
    fn superclass_after(&self, mut i: usize) -> Option<String> {
        let bytes = self.cleaned.as_bytes();
        let Some(next) = self.next_meaningful(i) else { return None };
        i = next;
        if i >= bytes.len() || bytes[i] != b':' {
            return None;
        }
        let (candidate, _, _) = self.word_at(i + 1)?;
        if EXCLUDED_CALL_HEADS.contains(&candidate.as_str()) {
            None
        } else {
            Some(candidate)
        }
    }

    fn objc_method_line(&self, at: usize) -> bool {
        let bytes = self.cleaned.as_bytes();
        let Some(next) = self.next_meaningful(at + 1) else { return false };
        if bytes[next] != b'(' {
            return false;
        }
        // Statement position: the previous non-whitespace character must end
        // a statement or open a line, so binary minus does not match.
        let mut k = at;
        while k > 0 {
            k -= 1;
            let byte = bytes[k] as char;
            if byte.is_ascii_whitespace() {
                continue;
            }
            return matches!(byte, '\n' | '{' | '}' | ';' | ':' | '>');
        }
        true
    }

    fn objc_method(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize) -> usize {
        let bytes = self.cleaned.as_bytes();
        let mut i = at + 1;
        // Skip the return-type parenthesised group.
        if let Some(next) = self.next_meaningful(i) {
            if bytes[next] == b'(' {
                if let Some(close) = self.matching_paren(next) {
                    i = close + 1;
                }
            }
        }
        let Some((name, _name_at, name_end)) = self.word_at(i) else { return i };
        // Selector text: name plus any ": part" pieces.
        let mut selector = name.clone();
        let mut j = name_end;
        while let Some(next) = self.next_meaningful(j) {
            if self.cleaned.as_bytes()[next] == b':' {
                if let Some((part, _, part_end)) = self.word_at(next + 1) {
                    selector.push(':');
                    selector.push_str(&part);
                    j = part_end;
                    continue;
                }
            }
            break;
        }
        let line = self.line_at(at);
        let mut detail = BTreeMap::new();
        detail.insert("confidence".into(), "lexical".into());
        detail.insert("granularity".into(), "lexical".into());
        detail.insert("span".into(), "coarse".into());
        detail.insert("selector".into(), bounded(&selector, TEXT_LIMIT));
        let owner_type = self.objc_scope_names.last().cloned();
        if let Some(owner_type) = &owner_type {
            detail.insert("owner_type".into(), owner_type.clone());
        }
        let node = b.add_node(NodeKind::Method, &name, Some(self.file), line, line, at as u64, at as u64, &selector, detail);
        let mut owned = false;
        if let Some(owner_type) = &owner_type {
            if let Some(scope) = self.scopes.iter().rev().find(|scope| scope.role == ScopeRole::Objc && &scope.name == owner_type) {
                if scope.node != 0 && scope.node != node {
                    b.add_edge(scope.node, node, EdgeKind::Contains, BTreeMap::new());
                    owned = true;
                }
            }
        }
        if !owned {
            b.add_edge(self.file_node, node, EdgeKind::Contains, BTreeMap::new());
        }
        if let Some(owner_type) = owner_type {
            pending.push(Pending::ImplMember { node, owner_type });
        }
        self.attach_pending_attribute(b, node);
        self.register_name(&name, node);
        self.note_def(b, node, line);
        self.suppress_name_end = Some(name_end);
        self.pending_body = Some(node);
        name_end
    }

    fn csharp_attribute(&mut self, b: &mut Builder, at: usize) -> Option<usize> {
        let bytes = self.cleaned.as_bytes();
        // Statement position only.
        let mut k = at;
        while k > 0 {
            k -= 1;
            let byte = bytes[k] as char;
            if byte.is_ascii_whitespace() {
                continue;
            }
            if !matches!(byte, '\n' | '{' | '}' | ';' | ':') {
                return None;
            }
            break;
        }
        let Some((name, _, name_end)) = self.word_at(at + 1) else { return None };
        let Some(close) = self.next_meaningful(name_end) else { return None };
        if self.cleaned.as_bytes()[close] != b']' {
            return None;
        }
        let node = self.add_attribute(b, at, &format!("[{name}]"));
        self.pending_attribute = Some(node);
        Some(close + 1)
    }

    fn ident(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, word: &str, i: usize) -> usize {
        if self.suppress_name_end == Some(i) {
            self.suppress_name_end = None;
            return i;
        }
        if matches!(self.lang, Language::Go) && word == "func" {
            return self.go_func(b, pending, at, i);
        }
        if DEFINITION_KEYWORDS.contains(&word) {
            return self.definition(b, pending, at, word, i);
        }
        if matches!(self.lang, Language::Go) && word == "type" {
            return self.go_type(b, pending, at, i);
        }
        if word == "type" && matches!(self.lang, Language::JsFamily) {
            return self.ts_type_alias(b, pending, at, i);
        }
        if matches!(word, "class" | "struct" | "interface" | "protocol" | "trait" | "enum" | "record" | "extension" | "object") {
            if word == "object" && self.previous_word_is(at, "companion") {
                return i;
            }
            return self.type_definition(b, pending, at, i, word);
        }
        if matches!(word, "module" | "namespace")
            && matches!(self.lang, Language::Ruby | Language::CFamily | Language::JsFamily | Language::CSharp | Language::Php)
        {
            return self.module_definition(b, pending, at, i, word == "module");
        }
        if matches!(word, "const" | "static" | "final" | "let" | "var" | "val")
            && self.constant_position()
        {
            return self.constant(b, pending, at, i);
        }
        if word == "new" && matches!(self.lang, Language::Jvm | Language::JsFamily | Language::CFamily) {
            if let Some((name, _, name_end)) = self.word_at(i) {
                if let Some(open) = self.next_meaningful(name_end) {
                    if self.cleaned.as_bytes()[open] == b'(' {
                        self.add_callsite(b, pending, name_end, &name, true);
                        self.suppress_name_end = Some(name_end);
                        return name_end;
                    }
                }
            }
        }
        // Call-expression detection: ident followed by "(" (macro "!(" forms
        // are Rust-only and never appear here).
        if let Some(open) = self.next_meaningful(i) {
            if self.cleaned.as_bytes()[open] == b'(' && !EXCLUDED_CALL_HEADS.contains(&word) {
                if let Some(close) = self.matching_paren(open) {
                    if let Some(mark) = self.after_paren_signature(close) {
                        let byte = self.cleaned.as_bytes()[mark];
                        if byte == b'{' && self.def_candidate(at) {
                            return self.braced_definition(b, pending, at, word, mark);
                        }
                        if byte == b';'
                            && self.brace_depth == 0
                            && matches!(self.lang, Language::CFamily | Language::Jvm | Language::ObjC | Language::CSharp)
                            && self.def_candidate(at)
                        {
                            return self.prototype(b, pending, at, word);
                        }
                    }
                }
                // Inside an interface-like scope, "Name(...)" is a method
                // declaration, not a call.
                if self.innermost_scope().is_some_and(|scope| scope.interface_like && scope.depth + 1 <= self.brace_depth) {
                    return self.interface_method(b, pending, at, i, word);
                }
                self.add_callsite(b, pending, at, word, false);
            }
        }
        i
    }

    fn constant_position(&self) -> bool {
        self.brace_depth == 0 || self.innermost_scope().is_some()
    }

    /// A definition candidate must sit at statement position: not a member
    /// access and not guarded by a control keyword.
    fn def_candidate(&self, name_at: usize) -> bool {
        let bytes = self.cleaned.as_bytes();
        let mut k = name_at;
        while k > 0 {
            k -= 1;
            let byte = bytes[k] as char;
            if byte.is_ascii_whitespace() {
                continue;
            }
            if matches!(byte, '.' | ')' | ']' | '>' | ':') {
                return false;
            }
            if byte.is_ascii_alphanumeric() || byte == '_' {
                // Walk back over the preceding identifier.
                let end = k + 1;
                while k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_') {
                    k -= 1;
                }
                let previous = &self.cleaned[k..end];
                return !EXCLUDED_CALL_HEADS.contains(&previous);
            }
            return true;
        }
        true
    }

    /// The identifier immediately before `at` (whitespace skipped), compared
    /// to `target`. Used for "companion object" right before "object".
    fn previous_word_is(&self, at: usize, target: &str) -> bool {
        let bytes = self.cleaned.as_bytes();
        let mut k = at;
        while k > 0 && (bytes[k - 1] as char).is_ascii_whitespace() {
            k -= 1;
        }
        if k == 0 {
            return false;
        }
        let end = k;
        while k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_') {
            k -= 1;
        }
        &self.cleaned[k..end] == target
    }

    fn definition(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, _at: usize, word: &str, i: usize) -> usize {
        // Ruby "def self.name".
        if let Some((first, _, after)) = self.word_at(i) {
            if first == "self" {
                if let Some(dot) = self.next_meaningful(after) {
                    if self.cleaned.as_bytes()[dot] == b'.' {
                        if let Some((name, name_at, name_end)) = self.word_at(dot + 1) {
                            self.emit_definition(b, pending, NodeKind::Function, &name, name_at, None, &format!("def self.{name}"));
                            self.pending_body = Some(self.last_emitted());
                            return name_end;
                        }
                    }
                }
            }
            if SKIPPED_NAME_PREFIXES.contains(&first.as_str()) {
                if let Some((second, second_at, second_end)) = self.word_at(after) {
                    if !DEFINITION_KEYWORDS.contains(&second.as_str()) {
                        self.emit_definition(b, pending, NodeKind::Function, &second, second_at, None, &format!("{first} {second}"));
                        self.pending_body = Some(self.last_emitted());
                        return second_end;
                    }
                }
            }
        }
        let Some((name, name_at, name_end)) = self.word_at(i) else { return i };
        self.emit_definition(b, pending, NodeKind::Function, &name, name_at, None, &format!("{word} {name}"));
        self.pending_body = Some(self.last_emitted());
        name_end
    }

    fn last_emitted(&self) -> u32 {
        self.names.values().next_back().and_then(|list| list.last().copied()).unwrap_or(u32::MAX)
    }

    fn go_func(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, _at: usize, mut i: usize) -> usize {
        let mut owner_type = None;
        if let Some(open) = self.next_meaningful(i) {
            if self.cleaned.as_bytes()[open] == b'(' {
                if let Some(close) = self.matching_paren(open) {
                    let inner = &self.cleaned[open + 1..close];
                    let mut last = None;
                    for run in inner.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                        if !run.is_empty() {
                            last = Some(run);
                        }
                    }
                    owner_type = last.map(str::to_owned);
                    i = close + 1;
                }
            }
        }
        let Some((name, name_at, name_end)) = self.word_at(i) else { return i };
        let node = self.emit_definition(b, pending, NodeKind::Function, &name, name_at, None, &format!("func {name}"));
        let detail_owner = owner_type.or_else(|| self.innermost_scope_name());
        if let Some(owner_type) = detail_owner {
            if let Some(entry) = b.nodes.get_mut(node as usize) {
                entry.detail.insert("owner_type".into(), owner_type.clone());
            }
            pending.push(Pending::ImplMember { node, owner_type });
        }
        self.pending_body = Some(node);
        name_end
    }

    fn go_type(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, _at: usize, i: usize) -> usize {
        let (name, name_at, mut after) = match self.word_at(i) {
            Some(value) => value,
            None => return i,
        };
        let mut type_kind = "type".to_owned();
        if let Some((keyword, _, next)) = self.word_at(after) {
            if matches!(keyword.as_str(), "struct" | "interface" | "union") {
                type_kind = if keyword == "union" { "struct".to_owned() } else { keyword.clone() };
                after = next;
            }
        }
        let node = self.emit_definition(b, pending, NodeKind::Type, &name, name_at, Some(&type_kind), &format!("type {name}"));
        self.pending_class = Some(node);
        after
    }

    fn ts_type_alias(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, _at: usize, mut i: usize) -> usize {
        let Some((name, name_at, name_end)) = self.word_at(i) else { return i };
        let node = self.emit_definition(b, pending, NodeKind::Type, &name, name_at, Some("type_alias"), &format!("type {name}"));
        self.pending_class = Some(node);
        i = name_end;
        // "type X = { ... }" object literal must not open a class scope.
        if let Some(mark) = self.next_meaningful(i) {
            if self.cleaned.as_bytes()[mark] == b'=' {
                self.pending_class = None;
            }
        }
        i
    }

    fn type_definition(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, _at: usize, i: usize, word: &str) -> usize {
        let Some((name, name_at, name_end)) = self.word_at(i) else { return i };
        let type_kind = match word {
            "class" => "class",
            "struct" => "struct",
            "interface" => "interface",
            "protocol" => "protocol",
            "trait" => "trait",
            "enum" => "enum",
            "record" => "record",
            "extension" => "extension",
            "object" => "object",
            _ => "type",
        };
        let signature = format!("{word} {name}");
        let node = self.emit_definition(b, pending, NodeKind::Type, &name, name_at, Some(type_kind), &signature);
        self.pending_class = Some(node);
        self.record_supertypes(pending, &name, name_end);
        name_end
    }

    fn record_supertypes(&mut self, pending: &mut Vec<Pending>, target: &str, mut i: usize) -> usize {
        let bytes = self.cleaned.as_bytes();
        let mut recorded = 0usize;
        let mut armed = false;
        while i < bytes.len() && recorded < 4 {
            let Some(next) = self.next_meaningful(i) else { break };
            i = next;
            let byte = bytes[i];
            let ch = byte as char;
            if ch == '{' || ch == ';' || ch == '(' || ch == '=' || ch == '<' {
                break;
            }
            if ch == ',' {
                armed = true;
                i += 1;
                continue;
            }
            if ch == ':' {
                armed = true;
                i += 1;
                continue;
            }
            if self.at_word(i, "extends") || self.at_word(i, "implements") {
                let skip = if self.at_word(i, "extends") { "extends".len() } else { "implements".len() };
                armed = true;
                i += skip;
                continue;
            }
            if byte.is_ascii_alphabetic() || byte == b'_' {
                let Some((candidate, _, after)) = self.word_at(i) else { break };
                if armed && !EXCLUDED_CALL_HEADS.contains(&candidate.as_str()) {
                    pending.push(Pending::ImplTrait { target: target.to_owned(), trait_name: candidate, lexical: true });
                    recorded += 1;
                }
                i = after;
                continue;
            }
            break;
        }
        i
    }

    fn module_definition(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, _at: usize, i: usize, is_module: bool) -> usize {
        let Some((name, name_at, name_end)) = self.word_at(i) else { return i };
        let node = self.emit_definition(
            b,
            pending,
            NodeKind::Module,
            &name,
            name_at,
            None,
            &format!("{} {name}", if is_module { "module" } else { "namespace" }),
        );
        self.pending_class = Some(node);
        name_end
    }

    fn constant(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, mut i: usize) -> usize {
        for _ in 0..3 {
            let Some((word, _, after)) = self.word_at(i) else { break };
            if SKIPPED_NAME_PREFIXES.contains(&word.as_str()) || TYPE_WORDS.contains(&word.as_str()) {
                i = after;
                continue;
            }
            break;
        }
        let Some((name, name_at, name_end)) = self.word_at(i) else { return i };
        // "const f = () => ..." / "static foo() {": a name followed by "("
        // is a function modifier prefix, not a constant.
        if let Some(open) = self.next_meaningful(name_end) {
            if self.cleaned.as_bytes()[open] == b'(' {
                if let Some(close) = self.matching_paren(open) {
                    if let Some(mark) = self.after_paren_signature(close) {
                        let byte = self.cleaned.as_bytes()[mark];
                        if byte == b'{' {
                            return self.braced_definition(b, pending, at, &name, mark);
                        }
                        if byte == b';' && self.brace_depth == 0 {
                            return self.prototype(b, pending, name_at, &name);
                        }
                    }
                }
            }
            // Arrow / function-expression assignment: "const f = (...) =>".
            if self.cleaned.as_bytes()[open] == b'='
                && self.cleaned.as_bytes().get(open + 1) != Some(&b'=')
            {
                if let Some(arrow) = self.arrow_after_equals(open) {
                    let node = self.emit_definition(b, pending, NodeKind::Function, &name, name_at, None, &format!("{name} = ..."));
                    if let Some(entry) = b.nodes.get_mut(node as usize) {
                        entry.detail.insert("arrow".into(), "true".into());
                    }
                    self.pending_body = Some(node);
                    let _ = arrow;
                    return open;
                }
            }
        }
        self.emit_definition(b, pending, NodeKind::Const, &name, name_at, None, &name);
        name_end
    }

    /// Detect "=> ( ... )" or "function"/"async" after an '=' sign.
    fn arrow_after_equals(&self, equals: usize) -> Option<usize> {
        let bytes = self.cleaned.as_bytes();
        let mut i = equals + 1;
        for _ in 0..8 {
            let Some(next) = self.next_meaningful(i) else { return None };
            let byte = bytes[next];
            if byte == b'(' {
                let close = self.matching_paren(next)?;
                let after = self.next_meaningful(close + 1)?;
                if bytes[after] == b'=' && bytes.get(after + 1) == Some(&b'>') {
                    return Some(after);
                }
                return None;
            }
            if byte.is_ascii_alphabetic() || byte == b'_' {
                let (word, _, after_word) = self.word_at(next)?;
                if matches!(word.as_str(), "async" | "function") {
                    i = after_word;
                    continue;
                }
                return None;
            }
            return None;
        }
        None
    }

    fn braced_definition(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, word: &str, brace_at: usize) -> usize {
        let kind = if self.innermost_scope_name().is_some() { NodeKind::Method } else { NodeKind::Function };
        let node = self.emit_definition(b, pending, kind, word, at, None, &format!("{word}(...)"));
        self.pending_body = Some(node);
        // Resume at the '{' so the body scope opens through the brace handler.
        brace_at
    }

    fn prototype(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, word: &str) -> usize {
        let node = self.emit_definition(b, pending, NodeKind::Function, word, at, None, &format!("{word}(...)"));
        if let Some(entry) = b.nodes.get_mut(node as usize) {
            entry.detail.insert("prototype".into(), "true".into());
        }
        let mut i = at;
        while i < self.cleaned.len() && self.cleaned.as_bytes()[i] != b';' && self.cleaned.as_bytes()[i] != b'\n' {
            i += 1;
        }
        i + 1
    }

    fn interface_method(&mut self, b: &mut Builder, pending: &mut Vec<Pending>, at: usize, i: usize, word: &str) -> usize {
        let node = self.emit_definition(b, pending, NodeKind::Method, word, at, None, &format!("{word}(...)"));
        if let Some(entry) = b.nodes.get_mut(node as usize) {
            entry.detail.insert("interface_member".into(), "true".into());
        }
        let _ = i;
        // Skip the declaration: parameter list plus an optional return type,
        // up to ';' or end of line.
        let mut j = at + word.len();
        while j < self.cleaned.len() {
            let byte = self.cleaned.as_bytes()[j];
            if byte == b';' || byte == b'\n' {
                return j + 1;
            }
            j += 1;
        }
        j
    }
}

fn is_csharp_keyword(word: &str) -> bool {
    matches!(
        word,
        "class" | "static" | "event" | "decimal" | "null" | "ref" | "var" | "value" | "string"
            | "bool" | "int" | "object" | "checked" | "unchecked" | "fixed" | "nameof"
    )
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