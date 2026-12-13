//! JavaScript source frontend.
//!
//! The frontend lexes and parses a useful ECMAScript subset: function,
//! arrow and method declarations, classes, const/let/var declarations, calls,
//! member access, imports and exports, template literals, object literals and
//! array literals. The parse tree is then walked into the program graph.
//!
//! Two things are resolved rather than guessed. A callback value resolves to
//! the function it names: an inline arrow is a lambda node, an identifier
//! that names a declared function or a function-valued variable resolves to
//! that declaration, and the call site carries the resolves_to edge. A
//! string that names a URL, a file path or a network API becomes a resource
//! node with a resource-to-code edge to the call that uses it.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::program_graph::*;

/// The backtick that opens a template literal.
const BACKTICK: char = '\u{60}';

/// One part of a template literal.
#[derive(Clone, Debug, PartialEq)]
enum TemplatePart {
    Text(String),
    Expr(String),
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Str(String),
    Template(Vec<TemplatePart>),
    Regex(String),
    Punct(String),
    Eof,
}

const KEYWORDS: &[&str] = &[
    "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do",
    "else", "export", "extends", "finally", "for", "function", "if", "import", "in", "instanceof",
    "let", "new", "of", "return", "static", "super", "switch", "this", "throw", "try", "typeof",
    "var", "void", "while", "with", "yield", "async", "await", "get", "set", "null", "true",
    "false", "implements",
];

fn is_keyword(word: &str) -> bool {
    KEYWORDS.contains(&word)
}

/// Words after which a slash starts a regular expression rather than a
/// division.
fn regex_allowed(previous: Option<&Tok>) -> bool {
    match previous {
        None => true,
        Some(Tok::Ident(word)) => matches!(
            word.as_str(),
            "return" | "typeof" | "case" | "in" | "of" | "new" | "delete" | "void" | "instanceof"
                | "do" | "else" | "yield" | "await" | "throw" | "default"
        ),
        Some(Tok::Punct(text)) => !matches!(text.as_str(), ")" | "]" | "}" | "++" | "--"),
        _ => false,
    }
}

fn scan_template(chars: &[char], start: usize) -> (Vec<TemplatePart>, usize) {
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut i = start + 1;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            text.push(c);
            if let Some(next) = chars.get(i + 1) {
                text.push(*next);
            }
            i += 2;
            continue;
        }
        if c == BACKTICK {
            i += 1;
            break;
        }
        if c == '$' && chars.get(i + 1) == Some(&'{') {
            if !text.is_empty() {
                parts.push(TemplatePart::Text(std::mem::take(&mut text)));
            }
            i += 2;
            let mut depth = 1usize;
            let mut source = String::new();
            while i < chars.len() && depth > 0 {
                let d = chars[i];
                if d == '{' {
                    depth += 1;
                    source.push(d);
                    i += 1;
                    continue;
                }
                if d == '}' {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                    source.push(d);
                    i += 1;
                    continue;
                }
                if d == '\'' || d == '"' {
                    let quote = d;
                    source.push(d);
                    i += 1;
                    while i < chars.len() {
                        if chars[i] == '\\' {
                            source.push(chars[i]);
                            if let Some(next) = chars.get(i + 1) {
                                source.push(*next);
                            }
                            i += 2;
                            continue;
                        }
                        source.push(chars[i]);
                        if chars[i] == quote {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                source.push(d);
                i += 1;
            }
            parts.push(TemplatePart::Expr(source));
            continue;
        }
        text.push(c);
        i += 1;
    }
    if !text.is_empty() {
        parts.push(TemplatePart::Text(text));
    }
    (parts, i)
}

fn lex(source: &str) -> Result<Vec<Tok>> {
    let chars: Vec<char> = source.chars().collect();
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let mut previous: Option<Tok> = None;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            let mut text = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' {
                    i += 1;
                    let Some(esc) = chars.get(i).copied() else { break };
                    match esc {
                        'n' => text.push('\n'),
                        'r' => text.push('\r'),
                        't' => text.push('\t'),
                        '0' => text.push('\0'),
                        'b' => text.push('\u{8}'),
                        'f' => text.push('\u{c}'),
                        'v' => text.push('\u{b}'),
                        '\\' => text.push('\\'),
                        '"' => text.push('"'),
                        '\'' => text.push('\''),
                        'u' => {
                            let hex: String = chars.iter().skip(i + 1).take(4).collect();
                            if hex.len() == 4 {
                                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                                    if let Some(decoded) = char::from_u32(code) {
                                        text.push(decoded);
                                    }
                                }
                                i += 4;
                            }
                        }
                        other => text.push(other),
                    }
                    i += 1;
                    continue;
                }
                if ch == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                text.push(ch);
                i += 1;
            }
            if !closed {
                return Err("JavaScript source has an unterminated string literal".into());
            }
            toks.push(Tok::Str(text));
            previous = Some(Tok::Str(String::new()));
            continue;
        }
        if c == BACKTICK {
            let (parts, next) = scan_template(&chars, i);
            i = next;
            toks.push(Tok::Template(parts));
            previous = Some(Tok::Ident("template".into()));
            continue;
        }
        if c == '/' && regex_allowed(previous.as_ref()) {
            let mut j = i + 1;
            let mut in_class = false;
            let mut closed = false;
            while j < chars.len() {
                let d = chars[j];
                if d == '\\' {
                    j += 2;
                    continue;
                }
                if d == '[' {
                    in_class = true;
                } else if d == ']' {
                    in_class = false;
                } else if d == '/' && !in_class {
                    closed = true;
                    break;
                } else if d == '\n' {
                    break;
                }
                j += 1;
            }
            if closed {
                let text: String = chars[i..=j].iter().collect();
                toks.push(Tok::Regex(text));
                previous = Some(Tok::Regex(String::new()));
                i = j + 1;
                while i < chars.len() && chars[i].is_ascii_alphabetic() {
                    i += 1;
                }
                continue;
            }
        }
        if c.is_ascii_digit() || (c == '.' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_digit()
                    || chars[i] == '.'
                    || chars[i] == 'e'
                    || chars[i] == 'E'
                    || ((chars[i] == '+' || chars[i] == '-')
                        && matches!(chars[i - 1], 'e' | 'E')))
            {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            toks.push(Tok::Num(text));
            previous = Some(Tok::Num(String::new()));
            continue;
        }
        if c.is_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$') {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            toks.push(Tok::Ident(text.clone()));
            previous = Some(Tok::Ident(text));
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        if matches!(
            two.as_str(),
            "=>" | "==" | "!=" | "===" | "!==" | "<=" | ">=" | "&&" | "||" | "??" | "?." | "++"
                | "--" | "+=" | "-=" | "*=" | "/=" | "%=" | "**" | "..." | "&=" | "|=" | "^="
        ) {
            toks.push(Tok::Punct(two.clone()));
            previous = Some(Tok::Punct(two));
            i += 2;
            continue;
        }
        if "()[]{};,.:?=+-*/%<>!&|^~".contains(c) {
            let text = c.to_string();
            toks.push(Tok::Punct(text.clone()));
            previous = Some(Tok::Punct(text));
            i += 1;
            continue;
        }
        return Err(format!("JavaScript source has an unexpected character {c}"));
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

#[derive(Clone, Debug, PartialEq)]
struct Param {
    name: String,
    rest: bool,
    default: Option<Box<Expr>>,
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Ident(String),
    Num(String),
    Str(String),
    Template(Vec<TemplatePart>),
    Regex(String),
    Bool(bool),
    Null,
    Member {
        object: Box<Expr>,
        property: String,
        computed: bool,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        optional: bool,
    },
    New {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    Arrow {
        params: Vec<Param>,
        body: Box<ArrowBody>,
    },
    Function {
        name: Option<String>,
        params: Vec<Param>,
        body: Vec<Stmt>,
    },
    Object(Vec<(String, Expr)>),
    Array(Vec<Expr>),
    Assign {
        target: Box<Expr>,
        value: Box<Expr>,
        operator: String,
    },
    Binary {
        operator: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Logical {
        operator: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        operator: String,
        argument: Box<Expr>,
    },
    Conditional {
        test: Box<Expr>,
        consequent: Box<Expr>,
        alternate: Box<Expr>,
    },
    Sequence(Vec<Expr>),
    Spread(Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
enum ArrowBody {
    Expression(Box<Expr>),
    Block(Vec<Stmt>),
}

#[derive(Clone, Debug, PartialEq)]
enum ClassMember {
    Method {
        name: String,
        params: Vec<Param>,
        body: Vec<Stmt>,
        is_static: bool,
        kind: String,
    },
    Field {
        name: String,
        value: Option<Expr>,
        is_static: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
enum Stmt {
    VarDecl {
        kind: String,
        declarations: Vec<(String, Option<Expr>)>,
    },
    Function {
        name: String,
        params: Vec<Param>,
        body: Vec<Stmt>,
    },
    Class {
        name: String,
        superclass: Option<String>,
        implements: Vec<String>,
        members: Vec<ClassMember>,
    },
    Import {
        source: String,
        specifiers: Vec<(String, String)>,
    },
    ExportNamed {
        names: Vec<(String, String)>,
        source: Option<String>,
    },
    ExportDefault {
        declaration: Option<Box<Stmt>>,
        expression: Option<Box<Expr>>,
    },
    ExportAll {
        source: String,
    },
    Expression(Expr),
    Block(Vec<Stmt>),
    If {
        test: Expr,
        consequent: Box<Stmt>,
        alternate: Option<Box<Stmt>>,
    },
    For {
        init: Option<Box<Stmt>>,
        test: Option<Expr>,
        update: Option<Expr>,
        body: Box<Stmt>,
    },
    ForIn {
        kind: Option<String>,
        name: String,
        source: Expr,
        body: Box<Stmt>,
    },
    While {
        test: Expr,
        body: Box<Stmt>,
    },
    Return(Option<Expr>),
    Throw(Option<Expr>),
    Try {
        block: Vec<Stmt>,
        parameter: Option<String>,
        handler: Option<Vec<Stmt>>,
        finalizer: Option<Vec<Stmt>>,
    },
    Break,
    Continue,
    Empty,
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn peek_at(&self, ahead: usize) -> &Tok {
        self.toks.get(self.pos + ahead).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let tok = self.toks.get(self.pos).cloned().unwrap_or(Tok::Eof);
        self.pos += 1;
        tok
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Tok::Ident(text) if text == word)
    }

    fn eat_word(&mut self, word: &str) -> bool {
        if self.is_word(word) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn is_punct(&self, punct: &str) -> bool {
        matches!(self.peek(), Tok::Punct(text) if text == punct)
    }

    fn eat_punct(&mut self, punct: &str) -> bool {
        if self.is_punct(punct) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, punct: &str) -> Result<()> {
        if self.eat_punct(punct) {
            Ok(())
        } else {
            Err(format!(
                "JavaScript parse error: expected {punct} at token {}",
                self.pos
            ))
        }
    }

    fn ident(&mut self) -> Result<String> {
        match self.bump() {
            Tok::Ident(text) => Ok(text),
            _ => Err(format!(
                "JavaScript parse error: expected a name at token {}",
                self.pos - 1
            )),
        }
    }

    /// The token index of the parenthesis that closes the one at `start`.
    fn matching_paren(&self, start: usize) -> Option<usize> {
        let mut depth = 0usize;
        let mut index = start;
        while index < self.toks.len() {
            match &self.toks[index] {
                Tok::Punct(text) if text == "(" => depth += 1,
                Tok::Punct(text) if text == ")" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(index);
                    }
                }
                Tok::Eof => return None,
                _ => {}
            }
            index += 1;
        }
        None
    }

    fn binding_name(&mut self) -> Result<String> {
        if self.eat_punct("[") {
            let mut parts = Vec::new();
            while !self.is_punct("]") {
                if self.eat_punct(",") {
                    continue;
                }
                parts.push(self.ident()?);
                if self.eat_punct(":") {
                    self.ident()?;
                }
            }
            self.expect_punct("]")?;
            return Ok(parts.join(","));
        }
        self.ident()
    }
}

fn parse_program(source: &str) -> Result<Vec<Stmt>> {
    let toks = lex(source)?;
    let mut parser = Parser { toks, pos: 0 };
    let mut out = Vec::new();
    while !matches!(parser.peek(), Tok::Eof) {
        out.push(parse_statement(&mut parser)?);
    }
    Ok(out)
}

fn parse_statement(parser: &mut Parser) -> Result<Stmt> {
    if parser.eat_punct(";") {
        return Ok(Stmt::Empty);
    }
    if parser.is_word("const") || parser.is_word("let") || parser.is_word("var") {
        let kind = parser.ident()?;
        let mut declarations = Vec::new();
        loop {
            let name = parser.binding_name()?;
            let value = if parser.eat_punct("=") {
                Some(parse_expression(parser)?)
            } else {
                None
            };
            declarations.push((name, value));
            if !parser.eat_punct(",") {
                break;
            }
        }
        parser.eat_punct(";");
        return Ok(Stmt::VarDecl { kind, declarations });
    }
    if parser.is_word("function")
        || (parser.is_word("async")
            && matches!(parser.peek_at(1), Tok::Ident(next) if next == "function"))
    {
        if parser.is_word("async") {
            parser.pos += 1;
        }
        parser.pos += 1;
        let name = if matches!(parser.peek(), Tok::Ident(_)) {
            parser.ident()?
        } else {
            String::new()
        };
        let params = parse_params(parser)?;
        let body = parse_block(parser)?;
        return Ok(Stmt::Function { name, params, body });
    }
    if parser.is_word("class") {
        parser.pos += 1;
        let name = parser.binding_name()?;
        let mut superclass = None;
        let mut implements = Vec::new();
        if parser.eat_word("extends") {
            superclass = Some(parser.binding_name()?);
        }
        if parser.eat_word("implements") {
            loop {
                implements.push(parser.binding_name()?);
                if !parser.eat_punct(",") {
                    break;
                }
            }
        }
        let mut members = Vec::new();
        parser.expect_punct("{")?;
        while !parser.eat_punct("}") {
            if parser.eat_punct(";") {
                continue;
            }
            let mut is_static = false;
            let mut kind = "method".to_string();
            if parser.is_word("static") && !matches!(parser.peek_at(1), Tok::Punct(p) if p == "(") {
                parser.pos += 1;
                is_static = true;
            }
            if parser.is_word("get") && !matches!(parser.peek_at(1), Tok::Punct(p) if p == "(") {
                parser.pos += 1;
                kind = "getter".to_string();
            }
            if parser.is_word("set") && !matches!(parser.peek_at(1), Tok::Punct(p) if p == "(") {
                parser.pos += 1;
                kind = "setter".to_string();
            }
            let member_name = if parser.eat_punct("[") {
                let mut text = String::new();
                while !parser.is_punct("]") {
                    match parser.bump() {
                        Tok::Str(text_value) => text.push_str(&text_value),
                        Tok::Ident(text_value) => text.push_str(&text_value),
                        Tok::Num(text_value) => text.push_str(&text_value),
                        _ => {}
                    }
                }
                parser.expect_punct("]")?;
                text
            } else if matches!(parser.peek(), Tok::Str(_)) {
                match parser.bump() {
                    Tok::Str(text) => text,
                    _ => String::new(),
                }
            } else {
                parser.binding_name()?
            };
            if parser.is_punct("(") {
                let params = parse_params(parser)?;
                let body = parse_block(parser)?;
                let member_kind = if member_name == "constructor" {
                    "constructor".to_string()
                } else {
                    kind
                };
                members.push(ClassMember::Method {
                    name: member_name,
                    params,
                    body,
                    is_static,
                    kind: member_kind,
                });
            } else {
                let value = if parser.eat_punct("=") {
                    Some(parse_expression(parser)?)
                } else {
                    None
                };
                parser.eat_punct(";");
                members.push(ClassMember::Field {
                    name: member_name,
                    value,
                    is_static,
                });
            }
        }
        return Ok(Stmt::Class {
            name,
            superclass,
            implements,
            members,
        });
    }
    if parser.is_word("import") {
        parser.pos += 1;
        let mut specifiers = Vec::new();
        let mut source = String::new();
        if !parser.is_punct("{")
            && !parser.is_punct("*")
            && !parser.is_word("from")
            && !matches!(parser.peek(), Tok::Str(_))
        {
            let name = parser.binding_name()?;
            specifiers.push(("default".to_string(), name));
            parser.eat_punct(",");
        }
        if parser.eat_punct("*") {
            parser.eat_word("as");
            let alias = parser.binding_name()?;
            specifiers.push(("*".to_string(), alias));
        } else if parser.eat_punct("{") {
            while !parser.eat_punct("}") {
                let name = parser.binding_name()?;
                let alias = if parser.eat_word("as") {
                    parser.binding_name()?
                } else {
                    name.clone()
                };
                specifiers.push((name, alias));
                if !parser.eat_punct(",") {
                    parser.eat_punct("}");
                    break;
                }
            }
        }
        if parser.eat_word("from") {
            if let Tok::Str(text) = parser.bump() {
                source = text;
            }
        } else if let Tok::Str(text) = parser.peek().clone() {
            parser.pos += 1;
            source = text;
        }
        parser.eat_punct(";");
        return Ok(Stmt::Import { source, specifiers });
    }
    if parser.is_word("export") {
        parser.pos += 1;
        if parser.eat_word("default") {
            if parser.is_word("function") {
                parser.pos += 1;
                let name = if matches!(parser.peek(), Tok::Ident(_)) {
                    parser.ident()?
                } else {
                    String::new()
                };
                let params = parse_params(parser)?;
                let body = parse_block(parser)?;
                return Ok(Stmt::ExportDefault {
                    declaration: Some(Box::new(Stmt::Function { name, params, body })),
                    expression: None,
                });
            }
            if parser.is_word("class") {
                let statement = parse_statement(parser)?;
                return Ok(Stmt::ExportDefault {
                    declaration: Some(Box::new(statement)),
                    expression: None,
                });
            }
            let expression = parse_expression(parser)?;
            parser.eat_punct(";");
            return Ok(Stmt::ExportDefault {
                declaration: None,
                expression: Some(Box::new(expression)),
            });
        }
        if parser.eat_punct("*") {
            let source = match parser.bump() {
                Tok::Str(text) => text,
                _ => String::new(),
            };
            parser.eat_punct(";");
            return Ok(Stmt::ExportAll { source });
        }
        if parser.eat_punct("{") {
            let mut names = Vec::new();
            while !parser.eat_punct("}") {
                let name = parser.binding_name()?;
                let alias = if parser.eat_word("as") {
                    parser.binding_name()?
                } else {
                    name.clone()
                };
                names.push((name, alias));
                if !parser.eat_punct(",") {
                    parser.eat_punct("}");
                    break;
                }
            }
            let source = if parser.eat_word("from") {
                match parser.bump() {
                    Tok::Str(text) => Some(text),
                    _ => None,
                }
            } else {
                None
            };
            parser.eat_punct(";");
            return Ok(Stmt::ExportNamed { names, source });
        }
        let statement = parse_statement(parser)?;
        return Ok(Stmt::ExportDefault {
            declaration: Some(Box::new(statement)),
            expression: None,
        });
    }
    if parser.is_word("if") {
        parser.pos += 1;
        parser.expect_punct("(")?;
        let test = parse_expression(parser)?;
        parser.expect_punct(")")?;
        let consequent = Box::new(parse_statement(parser)?);
        let alternate = if parser.eat_word("else") {
            Some(Box::new(parse_statement(parser)?))
        } else {
            None
        };
        return Ok(Stmt::If {
            test,
            consequent,
            alternate,
        });
    }
    if parser.is_word("while") {
        parser.pos += 1;
        parser.expect_punct("(")?;
        let test = parse_expression(parser)?;
        parser.expect_punct(")")?;
        let body = Box::new(parse_statement(parser)?);
        return Ok(Stmt::While { test, body });
    }
    if parser.is_word("for") {
        parser.pos += 1;
        parser.expect_punct("(")?;
        if parser.is_word("const") || parser.is_word("let") || parser.is_word("var") {
            let kind = parser.ident()?;
            let name = parser.binding_name()?;
            if parser.eat_word("of") || parser.eat_word("in") {
                let source = parse_expression(parser)?;
                parser.expect_punct(")")?;
                let body = Box::new(parse_statement(parser)?);
                return Ok(Stmt::ForIn {
                    kind: Some(kind),
                    name,
                    source,
                    body,
                });
            }
            let value = if parser.eat_punct("=") {
                Some(parse_expression(parser)?)
            } else {
                None
            };
            let init = Box::new(Stmt::VarDecl {
                kind,
                declarations: vec![(name, value)],
            });
            let test = if parser.is_punct(";") {
                None
            } else {
                Some(parse_expression(parser)?)
            };
            parser.expect_punct(";")?;
            let update = if parser.is_punct(")") {
                None
            } else {
                Some(parse_expression(parser)?)
            };
            parser.expect_punct(")")?;
            let body = Box::new(parse_statement(parser)?);
            return Ok(Stmt::For {
                init: Some(init),
                test,
                update,
                body,
            });
        }
        let init = if parser.is_punct(";") {
            None
        } else {
            Some(Box::new(parse_statement(parser)?))
        };
        parser.expect_punct(";")?;
        let test = if parser.is_punct(";") {
            None
        } else {
            Some(parse_expression(parser)?)
        };
        parser.expect_punct(";")?;
        let update = if parser.is_punct(")") {
            None
        } else {
            Some(parse_expression(parser)?)
        };
        parser.expect_punct(")")?;
        let body = Box::new(parse_statement(parser)?);
        return Ok(Stmt::For {
            init,
            test,
            update,
            body,
        });
    }
    if parser.is_word("return") {
        parser.pos += 1;
        let value = if parser.is_punct(";") || parser.is_punct("}") || matches!(parser.peek(), Tok::Eof)
        {
            None
        } else {
            Some(parse_expression(parser)?)
        };
        parser.eat_punct(";");
        return Ok(Stmt::Return(value));
    }
    if parser.is_word("throw") {
        parser.pos += 1;
        let value = parse_expression(parser)?;
        parser.eat_punct(";");
        return Ok(Stmt::Throw(Some(value)));
    }
    if parser.is_word("try") {
        parser.pos += 1;
        let block = parse_block_body(parser)?;
        let mut parameter = None;
        let mut handler = None;
        let mut finalizer = None;
        if parser.eat_word("catch") {
            if parser.eat_punct("(") {
                parameter = Some(parser.binding_name()?);
                parser.expect_punct(")")?;
            }
            handler = Some(parse_block_body(parser)?);
        }
        if parser.eat_word("finally") {
            finalizer = Some(parse_block_body(parser)?);
        }
        return Ok(Stmt::Try {
            block,
            parameter,
            handler,
            finalizer,
        });
    }
    if parser.is_word("break") {
        parser.pos += 1;
        parser.eat_punct(";");
        return Ok(Stmt::Break);
    }
    if parser.is_word("continue") {
        parser.pos += 1;
        parser.eat_punct(";");
        return Ok(Stmt::Continue);
    }
    if parser.is_punct("{") {
        return Ok(Stmt::Block(parse_block_body(parser)?));
    }
    let expression = parse_expression(parser)?;
    parser.eat_punct(";");
    Ok(Stmt::Expression(expression))
}

fn parse_block_body(parser: &mut Parser) -> Result<Vec<Stmt>> {
    parser.expect_punct("{")?;
    let mut out = Vec::new();
    while !parser.eat_punct("}") {
        if matches!(parser.peek(), Tok::Eof) {
            return Err("JavaScript parse error: a block was never closed".into());
        }
        out.push(parse_statement(parser)?);
    }
    Ok(out)
}

fn parse_block(parser: &mut Parser) -> Result<Vec<Stmt>> {
    parse_block_body(parser)
}

fn parse_params(parser: &mut Parser) -> Result<Vec<Param>> {
    parser.expect_punct("(")?;
    let mut out = Vec::new();
    while !parser.eat_punct(")") {
        let rest = parser.eat_punct("...");
        let name = parser.binding_name()?;
        let default = if parser.eat_punct("=") {
            Some(Box::new(parse_expression(parser)?))
        } else {
            None
        };
        out.push(Param { name, rest, default });
        if !parser.eat_punct(",") {
            parser.expect_punct(")")?;
            break;
        }
    }
    Ok(out)
}

fn parse_expression(parser: &mut Parser) -> Result<Expr> {
    parse_assignment(parser)
}

fn parse_assignment(parser: &mut Parser) -> Result<Expr> {
    let left = parse_conditional(parser)?;
    let operators = [
        "=", "+=", "-=", "*=", "/=", "%=", "**=", "&&=", "||=", "??=", "&=", "|=", "^=",
    ];
    if let Tok::Punct(punct) = parser.peek().clone() {
        if operators.contains(&punct.as_str()) {
            parser.pos += 1;
            let value = parse_assignment(parser)?;
            return Ok(Expr::Assign {
                target: Box::new(left),
                value: Box::new(value),
                operator: punct,
            });
        }
    }
    Ok(left)
}

fn parse_conditional(parser: &mut Parser) -> Result<Expr> {
    let test = parse_binary(parser, 0)?;
    if parser.eat_punct("?") {
        let consequent = parse_assignment(parser)?;
        parser.expect_punct(":")?;
        let alternate = parse_assignment(parser)?;
        return Ok(Expr::Conditional {
            test: Box::new(test),
            consequent: Box::new(consequent),
            alternate: Box::new(alternate),
        });
    }
    Ok(test)
}

fn binary_precedence(operator: &str) -> Option<u8> {
    Some(match operator {
        "??" => 1,
        "||" => 2,
        "&&" => 3,
        "|" => 4,
        "^" => 5,
        "&" => 6,
        "==" | "!=" | "===" | "!==" => 7,
        "<" | ">" | "<=" | ">=" | "instanceof" | "in" => 8,
        "<<" | ">>" | ">>>" => 9,
        "+" | "-" => 10,
        "*" | "/" | "%" => 11,
        "**" => 12,
        _ => return None,
    })
}

fn parse_binary(parser: &mut Parser, minimum: u8) -> Result<Expr> {
    let mut left = parse_unary(parser)?;
    loop {
        let operator = match parser.peek().clone() {
            Tok::Punct(text) => text,
            Tok::Ident(text) if text == "instanceof" || text == "in" => text,
            _ => break,
        };
        let Some(precedence) = binary_precedence(&operator) else {
            break;
        };
        if precedence < minimum {
            break;
        }
        parser.pos += 1;
        let right = if operator == "**" {
            parse_binary(parser, precedence)?
        } else {
            parse_binary(parser, precedence + 1)?
        };
        left = if operator == "&&" || operator == "||" || operator == "??" {
            Expr::Logical {
                operator,
                left: Box::new(left),
                right: Box::new(right),
            }
        } else {
            Expr::Binary {
                operator,
                left: Box::new(left),
                right: Box::new(right),
            }
        };
    }
    Ok(left)
}

fn parse_unary(parser: &mut Parser) -> Result<Expr> {
    if let Tok::Punct(punct) = parser.peek().clone() {
        if matches!(punct.as_str(), "!" | "~" | "+" | "-" | "++" | "--") {
            parser.pos += 1;
            let argument = parse_unary(parser)?;
            return Ok(Expr::Unary {
                operator: punct,
                argument: Box::new(argument),
            });
        }
    }
    if let Tok::Ident(word) = parser.peek().clone() {
        if matches!(word.as_str(), "typeof" | "void" | "delete" | "await") {
            parser.pos += 1;
            let argument = parse_unary(parser)?;
            return Ok(Expr::Unary {
                operator: word,
                argument: Box::new(argument),
            });
        }
    }
    parse_postfix(parser)
}

fn parse_postfix(parser: &mut Parser) -> Result<Expr> {
    let expr = parse_call_member(parser)?;
    if let Tok::Punct(punct) = parser.peek().clone() {
        if punct == "++" || punct == "--" {
            parser.pos += 1;
            return Ok(Expr::Unary {
                operator: punct,
                argument: Box::new(expr),
            });
        }
    }
    Ok(expr)
}

fn parse_call_member(parser: &mut Parser) -> Result<Expr> {
    let mut expr = if parser.is_word("new") {
        parser.pos += 1;
        let callee = parse_primary(parser)?;
        let args = if parser.is_punct("(") {
            parse_arguments(parser)?
        } else {
            Vec::new()
        };
        Expr::New {
            callee: Box::new(callee),
            args,
        }
    } else {
        parse_primary(parser)?
    };
    loop {
        if parser.eat_punct(".") {
            let property = parser.ident()?;
            expr = Expr::Member {
                object: Box::new(expr),
                property,
                computed: false,
            };
            continue;
        }
        if parser.eat_punct("?.") {
            if parser.is_punct("(") {
                let args = parse_arguments(parser)?;
                expr = Expr::Call {
                    callee: Box::new(expr),
                    args,
                    optional: true,
                };
                continue;
            }
            let property = parser.ident()?;
            expr = Expr::Member {
                object: Box::new(expr),
                property,
                computed: false,
            };
            continue;
        }
        if parser.eat_punct("[") {
            let index = parse_expression(parser)?;
            parser.expect_punct("]")?;
            let property = match index {
                Expr::Str(text) => text,
                Expr::Num(text) => text,
                _ => String::new(),
            };
            expr = Expr::Member {
                object: Box::new(expr),
                property,
                computed: true,
            };
            continue;
        }
        if parser.is_punct("(") {
            let args = parse_arguments(parser)?;
            expr = Expr::Call {
                callee: Box::new(expr),
                args,
                optional: false,
            };
            continue;
        }
        if let Tok::Template(parts) = parser.peek().clone() {
            parser.pos += 1;
            let mut args = Vec::new();
            for part in &parts {
                if let TemplatePart::Expr(source) = part {
                    let toks = lex(source)?;
                    let mut inner = Parser { toks, pos: 0 };
                    if let Ok(parsed) = parse_expression(&mut inner) {
                        args.push(parsed);
                    }
                }
            }
            expr = Expr::Call {
                callee: Box::new(expr),
                args,
                optional: false,
            };
            continue;
        }
        break;
    }
    Ok(expr)
}

fn parse_arguments(parser: &mut Parser) -> Result<Vec<Expr>> {
    parser.expect_punct("(")?;
    let mut out = Vec::new();
    while !parser.eat_punct(")") {
        if parser.eat_punct("...") {
            let argument = parse_expression(parser)?;
            out.push(Expr::Spread(Box::new(argument)));
        } else {
            out.push(parse_expression(parser)?);
        }
        if !parser.eat_punct(",") {
            parser.expect_punct(")")?;
            break;
        }
    }
    Ok(out)
}

fn parse_primary(parser: &mut Parser) -> Result<Expr> {
    match parser.peek().clone() {
        Tok::Num(text) => {
            parser.pos += 1;
            Ok(Expr::Num(text))
        }
        Tok::Str(text) => {
            parser.pos += 1;
            Ok(Expr::Str(text))
        }
        Tok::Regex(text) => {
            parser.pos += 1;
            Ok(Expr::Regex(text))
        }
        Tok::Template(parts) => {
            parser.pos += 1;
            Ok(Expr::Template(parts))
        }
        Tok::Punct(text) if text == "(" => {
            if let Some(close) = parser.matching_paren(parser.pos) {
                if matches!(parser.toks.get(close + 1), Some(Tok::Punct(p)) if p == "=>") {
                    let params = parse_params(parser)?;
                    parser.expect_punct("=>")?;
                    let body = if parser.is_punct("{") {
                        ArrowBody::Block(parse_block_body(parser)?)
                    } else {
                        ArrowBody::Expression(Box::new(parse_expression(parser)?))
                    };
                    return Ok(Expr::Arrow {
                        params,
                        body: Box::new(body),
                    });
                }
            }
            parser.pos += 1;
            let first = parse_expression(parser)?;
            if parser.eat_punct(",") {
                let mut items = vec![first];
                while !parser.is_punct(")") {
                    items.push(parse_expression(parser)?);
                    if !parser.eat_punct(",") {
                        break;
                    }
                }
                parser.expect_punct(")")?;
                return Ok(Expr::Sequence(items));
            }
            parser.expect_punct(")")?;
            Ok(first)
        }
        Tok::Punct(text) if text == "[" => {
            parser.pos += 1;
            let mut items = Vec::new();
            while !parser.eat_punct("]") {
                if parser.eat_punct("...") {
                    let argument = parse_expression(parser)?;
                    items.push(Expr::Spread(Box::new(argument)));
                } else {
                    items.push(parse_expression(parser)?);
                }
                if !parser.eat_punct(",") {
                    parser.expect_punct("]")?;
                    break;
                }
            }
            Ok(Expr::Array(items))
        }
        Tok::Punct(text) if text == "{" => {
            parser.pos += 1;
            let mut entries = Vec::new();
            while !parser.eat_punct("}") {
                if parser.eat_punct("...") {
                    let _ = parse_expression(parser)?;
                    if !parser.eat_punct(",") {
                        parser.eat_punct("}");
                        break;
                    }
                    continue;
                }
                let key = match parser.bump() {
                    Tok::Ident(text) => text,
                    Tok::Str(text) => text,
                    Tok::Num(text) => text,
                    Tok::Punct(text) if text == "[" => {
                        let mut inner = String::new();
                        while !parser.is_punct("]") {
                            match parser.bump() {
                                Tok::Str(text) => inner.push_str(&text),
                                Tok::Ident(text) => inner.push_str(&text),
                                Tok::Num(text) => inner.push_str(&text),
                                _ => {}
                            }
                        }
                        parser.expect_punct("]")?;
                        inner
                    }
                    other => {
                        return Err(format!(
                            "JavaScript parse error: {other:?} is not an object key"
                        ))
                    }
                };
                if parser.is_punct("(") {
                    let params = parse_params(parser)?;
                    let body = parse_block(parser)?;
                    entries.push((
                        key,
                        Expr::Function {
                            name: None,
                            params,
                            body,
                        },
                    ));
                } else if parser.eat_punct(":") {
                    let value = parse_expression(parser)?;
                    entries.push((key, value));
                } else {
                    entries.push((key.clone(), Expr::Ident(key)));
                }
                if !parser.eat_punct(",") {
                    parser.eat_punct("}");
                    break;
                }
            }
            Ok(Expr::Object(entries))
        }
        Tok::Ident(word) => {
            parser.pos += 1;
            match word.as_str() {
                "true" => return Ok(Expr::Bool(true)),
                "false" => return Ok(Expr::Bool(false)),
                "null" => return Ok(Expr::Null),
                "this" => return Ok(Expr::Ident("this".into())),
                "function" => {
                    let name = if matches!(parser.peek(), Tok::Ident(_)) {
                        Some(parser.ident()?)
                    } else {
                        None
                    };
                    let params = parse_params(parser)?;
                    let body = parse_block(parser)?;
                    return Ok(Expr::Function { name, params, body });
                }
                "async" if matches!(parser.peek_at(1), Tok::Ident(next) if next == "function") => {
                    parser.pos += 1;
                    let name = if matches!(parser.peek(), Tok::Ident(_)) {
                        Some(parser.ident()?)
                    } else {
                        None
                    };
                    let params = parse_params(parser)?;
                    let body = parse_block(parser)?;
                    return Ok(Expr::Function { name, params, body });
                }
                _ => {}
            }
            if parser.is_punct("=>") {
                parser.pos += 1;
                if parser.is_punct("(") {
                    let params = parse_params(parser)?;
                    let body = parse_block_body(parser)?;
                    return Ok(Expr::Arrow {
                        params,
                        body: Box::new(ArrowBody::Block(body)),
                    });
                }
                let name = parser.ident()?;
                let body = parse_expression(parser)?;
                return Ok(Expr::Arrow {
                    params: vec![Param {
                        name,
                        rest: false,
                        default: None,
                    }],
                    body: Box::new(ArrowBody::Expression(Box::new(body))),
                });
            }
            Ok(Expr::Ident(word))
        }
        other => Err(format!(
            "JavaScript parse error: {other:?} cannot start an expression"
        )),
    }
}

/// What a name resolves to.
#[derive(Clone, Debug)]
enum Symbol {
    Function(String),
    Lambda(String),
    Local(String),
    Class(String),
    Other,
}

struct Scope {
    node: String,
    symbols: Vec<(String, Symbol)>,
}

/// Walks the parse tree into the program graph.
struct Emitter<'a> {
    builder: &'a mut Builder,
    module: String,
    scopes: Vec<Scope>,
    classes: Vec<(String, Vec<(String, String)>)>,
}

impl<'a> Emitter<'a> {
    fn lookup(&self, name: &str) -> Option<Symbol> {
        for scope in self.scopes.iter().rev() {
            if let Some((_, symbol)) = scope.symbols.iter().find(|(key, _)| key == name) {
                return Some(symbol.clone());
            }
        }
        None
    }

    fn declare(&mut self, name: &str, symbol: Symbol) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.symbols.push((name.to_string(), symbol));
        }
    }

    fn statement(&mut self, scope: &str, label: &str, kind: &str) -> Option<String> {
        let id = self.builder.node(
            NodeKind::Statement,
            label,
            vec![("kind", s(kind)), ("scope", s(scope))],
        )?;
        self.builder
            .edge(scope, &id, EdgeKind::Contains, vec![("role", s("statement"))]);
        Some(id)
    }

    /// A string that names a URL or a path.
    fn resource_kind(text: &str) -> Option<&'static str> {
        let trimmed = text.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("file://")
            || lower.starts_with("ftp://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
            || lower.contains("://")
        {
            return Some("url");
        }
        if trimmed.starts_with('/')
            || trimmed.starts_with("./")
            || trimmed.starts_with("../")
            || trimmed.starts_with("~/")
        {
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

    fn constant(&mut self, scope: &str, value: &str, kind: &str) -> Option<String> {
        let id = self.builder.node(
            NodeKind::Constant,
            value,
            vec![("value", s(value)), ("constant_kind", s(kind))],
        )?;
        self.builder
            .edge(scope, &id, EdgeKind::Contains, vec![("role", s("constant"))]);
        Some(id)
    }

    fn resource(&mut self, scope: &str, value: &str, kind: &str, source: &str) -> Option<String> {
        let id = self.builder.node(
            NodeKind::Resource,
            value,
            vec![
                ("value", s(value)),
                ("resource_kind", s(kind)),
                ("source", s(source)),
            ],
        )?;
        self.builder
            .edge(scope, &id, EdgeKind::Contains, vec![("role", s("resource"))]);
        Some(id)
    }

    fn parameters(&mut self, owner: &str, params: &[Param]) {
        for (index, param) in params.iter().enumerate() {
            if let Some(id) = self.builder.node(
                NodeKind::Parameter,
                &param.name,
                vec![
                    ("name", s(&param.name)),
                    ("index", n(index)),
                    ("rest", Bool(param.rest)),
                    ("owner", s(owner)),
                ],
            ) {
                self.builder.edge(owner, &id, EdgeKind::Declares, vec![]);
                self.builder.edge(owner, &id, EdgeKind::Contains, vec![]);
            }
        }
    }

    fn emit_statements(&mut self, scope: &str, statements: &[Stmt]) {
        for statement in statements {
            self.emit_statement(scope, statement);
        }
    }

    fn emit_statement(&mut self, scope: &str, statement: &Stmt) {
        match statement {
            Stmt::VarDecl {
                kind,
                declarations,
            } => {
                for (name, value) in declarations {
                    let label = format!("{kind} {name}");
                    let Some(local_id) = self.builder.node(
                        NodeKind::Local,
                        &label,
                        vec![
                            ("name", s(name)),
                            ("kind", s(kind)),
                            ("scope", s(scope)),
                        ],
                    ) else {
                        continue;
                    };
                    self.builder
                        .edge(scope, &local_id, EdgeKind::Declares, vec![]);
                    self.builder
                        .edge(scope, &local_id, EdgeKind::Contains, vec![]);
                    let mut symbol = Symbol::Local(local_id.clone());
                    if let Some(value) = value {
                        let produced = self.emit_expression(scope, value);
                        if let Some(origin) = produced {
                            if origin != local_id {
                                self.builder.edge(
                                    &origin,
                                    &local_id,
                                    EdgeKind::FlowsTo,
                                    vec![("role", s("initialiser"))],
                                );
                            }
                            let is_function = self
                                .builder
                                .graph_node(&origin)
                                .map(|node| {
                                    node.kind == NodeKind::Lambda || node.kind == NodeKind::Function
                                })
                                .unwrap_or(false);
                            if is_function {
                                self.builder.edge(
                                    &local_id,
                                    &origin,
                                    EdgeKind::ResolvesTo,
                                    vec![("role", s("value"))],
                                );
                                symbol = Symbol::Lambda(origin.clone());
                            }
                        }
                    }
                    self.declare(name, symbol);
                }
            }
            Stmt::Function { name, params, body } => {
                let id = self.function_node(scope, name, params, body, NodeKind::Function);
                if let Some(id) = id {
                    self.declare(name, Symbol::Function(id));
                }
            }
            Stmt::Class {
                name,
                superclass,
                implements,
                members,
            } => {
                let class_id = self.class_node(scope, name, superclass, implements, members);
                if let Some(class_id) = class_id {
                    self.declare(name, Symbol::Class(class_id));
                }
            }
            Stmt::Import { source, specifiers } => {
                let statement_id = self.statement(scope, &format!("import {source}"), "import");
                let resource_id = self.resource(scope, source, "import", "import");
                if let (Some(resource), Some(statement)) = (resource_id, statement_id.as_ref()) {
                    self.builder
                        .edge(&resource, statement, EdgeKind::ResourceToCode, vec![]);
                }
                let module_id = self.builder.node(
                    NodeKind::Module,
                    source,
                    vec![("specifier", s(source)), ("external", Bool(true))],
                );
                if let Some(module_id) = module_id {
                    self.builder
                        .edge(&self.module, &module_id, EdgeKind::References, vec![]);
                }
                for (imported, alias) in specifiers {
                    if let Some(local_id) = self.builder.node(
                        NodeKind::Local,
                        alias,
                        vec![
                            ("name", s(alias)),
                            ("kind", s("import")),
                            ("imported", s(imported)),
                            ("scope", s(scope)),
                        ],
                    ) {
                        self.builder
                            .edge(scope, &local_id, EdgeKind::Declares, vec![]);
                        self.builder
                            .edge(scope, &local_id, EdgeKind::Contains, vec![]);
                        self.declare(alias, Symbol::Local(local_id));
                    }
                }
            }
            Stmt::ExportNamed { names, source } => {
                let statement_id = self.statement(scope, "export", "export");
                if let Some(source) = source {
                    let resource_id = self.resource(scope, source, "import", "export");
                    if let (Some(resource), Some(statement)) = (resource_id, statement_id.as_ref()) {
                        self.builder
                            .edge(&resource, statement, EdgeKind::ResourceToCode, vec![]);
                    }
                    let module_id = self.builder.node(
                        NodeKind::Module,
                        source,
                        vec![("specifier", s(source)), ("external", Bool(true))],
                    );
                    if let Some(module_id) = module_id {
                        self.builder
                            .edge(&self.module, &module_id, EdgeKind::References, vec![]);
                    }
                }
                for (name, alias) in names {
                    if let Some(local_id) = self.builder.node(
                        NodeKind::Local,
                        alias,
                        vec![
                            ("name", s(alias)),
                            ("kind", s("export")),
                            ("exported", s(name)),
                            ("scope", s(scope)),
                        ],
                    ) {
                        self.builder
                            .edge(scope, &local_id, EdgeKind::Declares, vec![]);
                        self.builder
                            .edge(scope, &local_id, EdgeKind::Contains, vec![]);
                        self.declare(alias, Symbol::Local(local_id));
                    }
                }
            }
            Stmt::ExportAll { source } => {
                let statement_id = self.statement(scope, &format!("export all {source}"), "export");
                let resource_id = self.resource(scope, source, "import", "export");
                if let (Some(resource), Some(statement)) = (resource_id, statement_id.as_ref()) {
                    self.builder
                        .edge(&resource, statement, EdgeKind::ResourceToCode, vec![]);
                }
                let module_id = self.builder.node(
                    NodeKind::Module,
                    source,
                    vec![("specifier", s(source)), ("external", Bool(true))],
                );
                if let Some(module_id) = module_id {
                    self.builder
                        .edge(&self.module, &module_id, EdgeKind::References, vec![]);
                }
            }
            Stmt::ExportDefault {
                declaration,
                expression,
            } => {
                let statement_id = self.statement(scope, "export default", "export");
                if let Some(declaration) = declaration {
                    self.emit_statement(scope, declaration);
                }
                if let Some(expression) = expression {
                    let produced = self.emit_expression(scope, expression);
                    if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                        self.builder.edge(
                            &produced,
                            statement,
                            EdgeKind::FlowsTo,
                            vec![("role", s("exported"))],
                        );
                    }
                }
            }
            Stmt::Expression(expression) => {
                let statement_id = self.statement(scope, "expression", "expression");
                let produced = self.emit_expression(scope, expression);
                if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                    self.builder
                        .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("value"))]);
                }
            }
            Stmt::Block(body) => {
                let block_id = self
                    .builder
                    .node(NodeKind::Block, "block", vec![("scope", s(scope))]);
                if let Some(block_id) = block_id {
                    self.builder
                        .edge(scope, &block_id, EdgeKind::Contains, vec![("role", s("block"))]);
                    self.scopes.push(Scope {
                        node: block_id.clone(),
                        symbols: Vec::new(),
                    });
                    self.emit_statements(&block_id, body);
                    self.scopes.pop();
                }
            }
            Stmt::If {
                test,
                consequent,
                alternate,
            } => {
                let statement_id = self.statement(scope, "if", "if");
                let produced = self.emit_expression(scope, test);
                if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                    self.builder
                        .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("test"))]);
                }
                self.emit_statement(scope, consequent);
                if let Some(alternate) = alternate {
                    self.emit_statement(scope, alternate);
                }
            }
            Stmt::For {
                init,
                test,
                update,
                body,
            } => {
                let statement_id = self.statement(scope, "for", "for");
                if let Some(init) = init {
                    self.emit_statement(scope, init);
                }
                if let Some(test) = test {
                    let produced = self.emit_expression(scope, test);
                    if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                        self.builder
                            .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("test"))]);
                    }
                }
                if let Some(update) = update {
                    self.emit_expression(scope, update);
                }
                self.emit_statement(scope, body);
            }
            Stmt::ForIn {
                kind,
                name,
                source,
                body,
            } => {
                let statement_id = self.statement(scope, "for in", "for");
                let produced = self.emit_expression(scope, source);
                if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                    self.builder
                        .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("source"))]);
                }
                let local_id = self.builder.node(
                    NodeKind::Local,
                    name,
                    vec![
                        ("name", s(name)),
                        ("kind", s(kind.as_deref().unwrap_or("in"))),
                        ("scope", s(scope)),
                    ],
                );
                if let Some(local_id) = local_id {
                    self.builder
                        .edge(scope, &local_id, EdgeKind::Declares, vec![]);
                    self.builder
                        .edge(scope, &local_id, EdgeKind::Contains, vec![]);
                    self.declare(name, Symbol::Local(local_id));
                }
                self.emit_statement(scope, body);
            }
            Stmt::While { test, body } => {
                let statement_id = self.statement(scope, "while", "while");
                let produced = self.emit_expression(scope, test);
                if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                    self.builder
                        .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("test"))]);
                }
                self.emit_statement(scope, body);
            }
            Stmt::Return(value) => {
                let statement_id = self.statement(scope, "return", "return");
                if let Some(value) = value {
                    let produced = self.emit_expression(scope, value);
                    if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                        self.builder
                            .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("value"))]);
                    }
                }
            }
            Stmt::Throw(value) => {
                let statement_id = self.statement(scope, "throw", "throw");
                if let Some(value) = value {
                    let produced = self.emit_expression(scope, value);
                    if let (Some(produced), Some(statement)) = (produced, statement_id.as_ref()) {
                        self.builder
                            .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("value"))]);
                    }
                }
            }
            Stmt::Try {
                block,
                parameter,
                handler,
                finalizer,
            } => {
                let statement_id = self.statement(scope, "try", "try");
                let block_id = self.builder.node(
                    NodeKind::Block,
                    "try block",
                    vec![("scope", s(scope))],
                );
                if let Some(block_id) = block_id {
                    self.builder
                        .edge(scope, &block_id, EdgeKind::Contains, vec![("role", s("block"))]);
                    if let Some(statement) = statement_id.as_ref() {
                        self.builder.edge(
                            statement,
                            &block_id,
                            EdgeKind::Contains,
                            vec![("role", s("block"))],
                        );
                    }
                    self.scopes.push(Scope {
                        node: block_id.clone(),
                        symbols: Vec::new(),
                    });
                    self.emit_statements(&block_id, block);
                    self.scopes.pop();
                }
                if let Some(parameter) = parameter {
                    let local_id = self.builder.node(
                        NodeKind::Local,
                        parameter,
                        vec![
                            ("name", s(parameter)),
                            ("kind", s("catch")),
                            ("scope", s(scope)),
                        ],
                    );
                    if let Some(local_id) = local_id {
                        self.builder
                            .edge(scope, &local_id, EdgeKind::Declares, vec![]);
                        self.builder
                            .edge(scope, &local_id, EdgeKind::Contains, vec![]);
                        self.declare(parameter, Symbol::Local(local_id));
                    }
                }
                if let Some(handler) = handler {
                    let handler_id = self.builder.node(
                        NodeKind::Block,
                        "catch block",
                        vec![("scope", s(scope))],
                    );
                    if let Some(handler_id) = handler_id {
                        self.builder
                            .edge(scope, &handler_id, EdgeKind::Contains, vec![("role", s("block"))]);
                        self.scopes.push(Scope {
                            node: handler_id.clone(),
                            symbols: Vec::new(),
                        });
                        self.emit_statements(&handler_id, handler);
                        self.scopes.pop();
                    }
                }
                if let Some(finalizer) = finalizer {
                    let finally_id = self.builder.node(
                        NodeKind::Block,
                        "finally block",
                        vec![("scope", s(scope))],
                    );
                    if let Some(finally_id) = finally_id {
                        self.builder
                            .edge(scope, &finally_id, EdgeKind::Contains, vec![("role", s("block"))]);
                        self.scopes.push(Scope {
                            node: finally_id.clone(),
                            symbols: Vec::new(),
                        });
                        self.emit_statements(&finally_id, finalizer);
                        self.scopes.pop();
                    }
                }
            }
            Stmt::Break | Stmt::Continue | Stmt::Empty => {}
        }
    }

    fn function_node(
        &mut self,
        scope: &str,
        name: &str,
        params: &[Param],
        body: &[Stmt],
        kind: NodeKind,
    ) -> Option<String> {
        let label = if name.is_empty() {
            "<anonymous>".to_string()
        } else {
            name.to_string()
        };
        let id = self.builder.node(
            kind,
            &label,
            vec![
                ("name", s(name)),
                ("scope", s(scope)),
                ("kind", s(kind.as_str())),
            ],
        )?;
        self.builder
            .edge(scope, &id, EdgeKind::Declares, vec![("role", s("declaration"))]);
        self.builder
            .edge(scope, &id, EdgeKind::Contains, vec![("role", s("function"))]);
        self.parameters(&id, params);
        self.scopes.push(Scope {
            node: id.clone(),
            symbols: Vec::new(),
        });
        for param in params {
            self.declare(&param.name, Symbol::Other);
        }
        let body_id = self.builder.node(
            NodeKind::Block,
            &format!("{label} body"),
            vec![("scope", s(&id))],
        );
        if let Some(body_id) = body_id {
            self.builder
                .edge(&id, &body_id, EdgeKind::Contains, vec![("role", s("body"))]);
            self.emit_statements(&body_id, body);
        } else {
            self.emit_statements(&id, body);
        }
        self.scopes.pop();
        Some(id)
    }

    fn class_node(
        &mut self,
        scope: &str,
        name: &str,
        superclass: &Option<String>,
        implements: &[String],
        members: &[ClassMember],
    ) -> Option<String> {
        let id = self
            .builder
            .node(NodeKind::Type, name, vec![("name", s(name)), ("scope", s(scope))])?;
        self.builder
            .edge(scope, &id, EdgeKind::Declares, vec![("role", s("class"))]);
        self.builder
            .edge(scope, &id, EdgeKind::Contains, vec![("role", s("class"))]);
        if let Some(superclass) = superclass {
            let parent = self.builder.node(
                NodeKind::Type,
                superclass,
                vec![("name", s(superclass)), ("external", Bool(true))],
            );
            if let Some(parent) = parent {
                self.builder.edge(&id, &parent, EdgeKind::Extends, vec![]);
            }
        }
        for contract in implements {
            let interface_id = self.builder.node(
                NodeKind::Interface,
                contract,
                vec![("name", s(contract)), ("external", Bool(true))],
            );
            if let Some(interface_id) = interface_id {
                self.builder.edge(&id, &interface_id, EdgeKind::Implements, vec![]);
            }
        }
        let mut fields: Vec<(String, String)> = Vec::new();
        for member in members {
            if let ClassMember::Field {
                name: member_name,
                is_static: static_value,
                ..
            } = member
            {
                let field_id = self.builder.node(
                    NodeKind::Field,
                    &format!("{name}.{member_name}"),
                    vec![
                        ("name", s(member_name)),
                        ("class", s(name)),
                        ("static", Bool(*static_value)),
                    ],
                );
                if let Some(field_id) = field_id {
                    self.builder
                        .edge(&id, &field_id, EdgeKind::Declares, vec![]);
                    self.builder.edge(
                        &id,
                        &field_id,
                        EdgeKind::Contains,
                        vec![("role", s("field"))],
                    );
                    fields.push((member_name.clone(), field_id.clone()));
                }
            }
        }
        self.classes.push((name.to_string(), fields.clone()));
        for member in members {
            if let ClassMember::Field {
                name: member_name,
                value: Some(value),
                ..
            } = member
            {
                if let Some((_, field_id)) = fields
                    .iter()
                    .find(|(field_name, _)| field_name == member_name)
                {
                    let produced = self.emit_expression(&id, value);
                    if let Some(produced) = produced {
                        self.builder.edge(
                            &produced,
                            field_id,
                            EdgeKind::FlowsTo,
                            vec![("role", s("initialiser"))],
                        );
                    }
                }
            }
        }
        for member in members {
            let ClassMember::Method {
                name: member_name,
                params,
                body,
                is_static: static_value,
                kind: member_kind,
            } = member
            else {
                continue;
            };
            let node_kind = if member_kind == "constructor" {
                NodeKind::Constructor
            } else {
                NodeKind::Method
            };
            let label = format!("{name}.{member_name}");
            let method_id = self.builder.node(
                node_kind,
                &label,
                vec![
                    ("name", s(member_name)),
                    ("class", s(name)),
                    ("static", Bool(*static_value)),
                    ("member_kind", s(member_kind)),
                ],
            );
            if let Some(method_id) = method_id {
                self.builder
                    .edge(&id, &method_id, EdgeKind::Declares, vec![]);
                self.builder.edge(
                    &id,
                    &method_id,
                    EdgeKind::Contains,
                    vec![("role", s("method"))],
                );
                self.parameters(&method_id, params);
                self.scopes.push(Scope {
                    node: method_id.clone(),
                    symbols: Vec::new(),
                });
                let body_id = self.builder.node(
                    NodeKind::Block,
                    &format!("{label} body"),
                    vec![("scope", s(&method_id))],
                );
                if let Some(body_id) = body_id {
                    self.builder.edge(
                        &method_id,
                        &body_id,
                        EdgeKind::Contains,
                        vec![("role", s("body"))],
                    );
                    self.emit_statements(&body_id, body);
                }
                self.scopes.pop();
            }
        }
        Some(id)
    }

    /// Emit an expression and return the node that carries its value.
    fn emit_expression(&mut self, scope: &str, expression: &Expr) -> Option<String> {
        match expression {
            Expr::Ident(name) => match self.lookup(name) {
                Some(Symbol::Local(id)) => Some(id),
                Some(Symbol::Function(id)) | Some(Symbol::Lambda(id)) => Some(id),
                Some(Symbol::Class(id)) => Some(id),
                _ => None,
            },
            Expr::Num(text) => self.constant(scope, text, "number"),
            Expr::Str(text) => self.constant(scope, text, "string"),
            Expr::Bool(flag) => {
                self.constant(scope, if *flag { "true" } else { "false" }, "boolean")
            }
            Expr::Null => self.constant(scope, "null", "null"),
            Expr::Regex(text) => self.constant(scope, text, "regular_expression"),
            Expr::Template(parts) => {
                let mut last = None;
                for part in parts {
                    match part {
                        TemplatePart::Text(text) => {
                            last = self.constant(scope, text, "template_text");
                        }
                        TemplatePart::Expr(source) => {
                            let toks = lex(source).ok()?;
                            let mut parser = Parser { toks, pos: 0 };
                            if let Ok(parsed) = parse_expression(&mut parser) {
                                last = self.emit_expression(scope, &parsed);
                            }
                        }
                    }
                }
                last
            }
            Expr::Member {
                object,
                property,
                computed,
            } => {
                let _ = self.emit_expression(scope, object);
                let is_this = matches!(&**object, Expr::Ident(name) if name == "this");
                if !computed && is_this {
                    for (_, fields) in self.classes.clone() {
                        if let Some((_, field_id)) = fields.iter().find(|(name, _)| name == property) {
                            let statement = self.builder.node(
                                NodeKind::Statement,
                                &format!("this.{property}"),
                                vec![("kind", s("member")), ("property", s(property))],
                            );
                            if let Some(statement) = statement {
                                self.builder.edge(
                                    scope,
                                    &statement,
                                    EdgeKind::Contains,
                                    vec![("role", s("statement"))],
                                );
                                self.builder
                                    .edge(&statement, field_id, EdgeKind::References, vec![]);
                            }
                            return Some(field_id.clone());
                        }
                    }
                }
                None
            }
            Expr::Call {
                callee,
                args,
                optional,
            } => {
                let callee_name = match &**callee {
                    Expr::Ident(name) => Some(name.clone()),
                    Expr::Member { property, .. } => Some(property.clone()),
                    _ => None,
                };
                let is_fetch = callee_name.as_deref() == Some("fetch");
                let mut arguments: Vec<Option<String>> = Vec::new();
                for (index, argument) in args.iter().enumerate() {
                    let value = match argument {
                        Expr::Str(text) if is_fetch && index == 0 => {
                            match Self::resource_kind(text) {
                                Some(kind) => self.resource(scope, text, kind, "fetch"),
                                None => self.constant(scope, text, "string"),
                            }
                        }
                        Expr::Str(text) => self.constant(scope, text, "string"),
                        other => self.emit_expression(scope, other),
                    };
                    arguments.push(value);
                }
                let name = callee_name
                    .clone()
                    .unwrap_or_else(|| "<expression>".to_string());
                let call_site = self.builder.node(
                    NodeKind::CallSite,
                    &name,
                    vec![
                        ("name", s(&name)),
                        ("scope", s(scope)),
                        ("argument_count", n(args.len())),
                        ("optional", Bool(*optional)),
                    ],
                );
                let Some(call_site) = call_site else {
                    return None;
                };
                self.builder
                    .edge(scope, &call_site, EdgeKind::Contains, vec![("role", s("call"))]);
                let call = self.builder.node(
                    NodeKind::Call,
                    &name,
                    vec![
                        ("name", s(&name)),
                        ("receiver", s(&callee_name.clone().unwrap_or_default())),
                        ("argument_count", n(args.len())),
                    ],
                );
                if let Some(call) = call.clone() {
                    self.builder
                        .edge(&call_site, &call, EdgeKind::Calls, vec![("role", s("callee"))]);
                }
                for (index, argument) in args.iter().enumerate() {
                    let produced = arguments.get(index).cloned().flatten();
                    if let Some(produced) = produced.clone() {
                        if produced != call_site {
                            self.builder.edge(
                                &produced,
                                &call_site,
                                EdgeKind::FlowsTo,
                                vec![("role", s("argument"))],
                            );
                        }
                    }
                    match argument {
                        Expr::Arrow { .. } | Expr::Function { .. } => {
                            if let Some(produced) = produced {
                                self.builder.edge(
                                    &call_site,
                                    &produced,
                                    EdgeKind::ResolvesTo,
                                    vec![("role", s("callback")), ("argument_index", n(index))],
                                );
                            }
                        }
                        Expr::Ident(name) => {
                            let target = match self.lookup(name) {
                                Some(Symbol::Function(id)) => Some((id, "function")),
                                Some(Symbol::Lambda(id)) => Some((id, "lambda")),
                                _ => None,
                            };
                            if let Some((target, role)) = target {
                                self.builder.edge(
                                    &call_site,
                                    &target,
                                    EdgeKind::ResolvesTo,
                                    vec![("role", s("callback")), ("argument_index", n(index))],
                                );
                                if let Some(call) = call.clone() {
                                    self.builder.edge(
                                        &call,
                                        &target,
                                        EdgeKind::ResolvesTo,
                                        vec![("role", s(role))],
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(call) = call {
                    if let Some(target) = match self.lookup(&name) {
                        Some(Symbol::Function(id)) => Some(id),
                        _ => None,
                    } {
                        self.builder
                            .edge(&call, &target, EdgeKind::ResolvesTo, vec![("role", s("function"))]);
                    }
                }
                if is_fetch {
                    if let Some(argument) = arguments.first().cloned().flatten() {
                        let is_resource = self
                            .builder
                            .graph_node(&argument)
                            .map(|node| node.kind == NodeKind::Resource)
                            .unwrap_or(false);
                        if is_resource {
                            self.builder
                                .edge(&argument, &call_site, EdgeKind::ResourceToCode, vec![]);
                        }
                    }
                }
                Some(call_site)
            }
            Expr::New { callee, args } => {
                let name = match &**callee {
                    Expr::Ident(name) => name.clone(),
                    Expr::Member { property, .. } => property.clone(),
                    _ => "<expression>".to_string(),
                };
                let mut arguments: Vec<Option<String>> = Vec::new();
                for (index, argument) in args.iter().enumerate() {
                    let value = match argument {
                        Expr::Str(text) if name == "URL" && index == 0 => {
                            match Self::resource_kind(text) {
                                Some(kind) => self.resource(scope, text, kind, "URL"),
                                None => self.constant(scope, text, "string"),
                            }
                        }
                        Expr::Str(text) => self.constant(scope, text, "string"),
                        other => self.emit_expression(scope, other),
                    };
                    arguments.push(value);
                }
                let call_site = self.builder.node(
                    NodeKind::CallSite,
                    &format!("new {name}"),
                    vec![
                        ("name", s(&name)),
                        ("scope", s(scope)),
                        ("argument_count", n(args.len())),
                        ("operator", s("new")),
                    ],
                );
                let Some(call_site) = call_site else {
                    return None;
                };
                self.builder
                    .edge(scope, &call_site, EdgeKind::Contains, vec![("role", s("call"))]);
                let call = self.builder.node(
                    NodeKind::Call,
                    &format!("{name} constructor"),
                    vec![
                        ("name", s(&name)),
                        ("owner", s(&name)),
                        ("reference_kind", s("constructor")),
                    ],
                );
                if let Some(call) = call.clone() {
                    self.builder
                        .edge(&call_site, &call, EdgeKind::Calls, vec![("role", s("callee"))]);
                }
                for (index, argument) in args.iter().enumerate() {
                    if let Some(produced) = arguments.get(index).cloned().flatten() {
                        if produced != call_site {
                            self.builder.edge(
                                &produced,
                                &call_site,
                                EdgeKind::FlowsTo,
                                vec![("role", s("argument"))],
                            );
                        }
                    }
                }
                if name == "XMLHttpRequest" {
                    if let Some(resource) =
                        self.resource(scope, "XMLHttpRequest", "api", "XMLHttpRequest")
                    {
                        self.builder
                            .edge(&resource, &call_site, EdgeKind::ResourceToCode, vec![]);
                    }
                }
                if let Some(target) = match self.lookup(&name) {
                    Some(Symbol::Class(id)) => Some(id),
                    _ => None,
                } {
                    if let Some(call) = call {
                        self.builder
                            .edge(&call, &target, EdgeKind::ResolvesTo, vec![("role", s("class"))]);
                    }
                }
                Some(call_site)
            }
            Expr::Arrow { params, body } => {
                let statements = match &**body {
                    ArrowBody::Block(body) => body.clone(),
                    ArrowBody::Expression(expression) => {
                        vec![Stmt::Expression((**expression).clone())]
                    }
                };
                let id = self.builder.node(
                    NodeKind::Lambda,
                    "<lambda>",
                    vec![("scope", s(scope)), ("kind", s("lambda"))],
                );
                let Some(id) = id else {
                    return None;
                };
                self.builder
                    .edge(scope, &id, EdgeKind::Contains, vec![("role", s("lambda"))]);
                self.parameters(&id, params);
                self.scopes.push(Scope {
                    node: id.clone(),
                    symbols: Vec::new(),
                });
                for param in params {
                    self.declare(&param.name, Symbol::Other);
                }
                let body_id = self.builder.node(
                    NodeKind::Block,
                    "lambda body",
                    vec![("scope", s(&id))],
                );
                if let Some(body_id) = body_id {
                    self.builder
                        .edge(&id, &body_id, EdgeKind::Contains, vec![("role", s("body"))]);
                    self.emit_statements(&body_id, &statements);
                }
                self.scopes.pop();
                Some(id)
            }
            Expr::Function { name, params, body } => {
                let label = name.clone().unwrap_or_else(|| "<anonymous>".to_string());
                let id = self.builder.node(
                    NodeKind::Function,
                    &label,
                    vec![
                        ("name", s(name.as_deref().unwrap_or(""))),
                        ("scope", s(scope)),
                        ("kind", s("function")),
                    ],
                );
                let Some(id) = id else {
                    return None;
                };
                self.builder
                    .edge(scope, &id, EdgeKind::Contains, vec![("role", s("function"))]);
                self.parameters(&id, params);
                self.scopes.push(Scope {
                    node: id.clone(),
                    symbols: Vec::new(),
                });
                for param in params {
                    self.declare(&param.name, Symbol::Other);
                }
                let body_id = self.builder.node(
                    NodeKind::Block,
                    &format!("{label} body"),
                    vec![("scope", s(&id))],
                );
                if let Some(body_id) = body_id {
                    self.builder
                        .edge(&id, &body_id, EdgeKind::Contains, vec![("role", s("body"))]);
                    self.emit_statements(&body_id, body);
                }
                self.scopes.pop();
                Some(id)
            }
            Expr::Object(entries) => {
                let object_id = self.builder.node(
                    NodeKind::Constant,
                    "object literal",
                    vec![("constant_kind", s("object"))],
                );
                if let Some(object_id) = object_id.clone() {
                    self.builder.edge(
                        scope,
                        &object_id,
                        EdgeKind::Contains,
                        vec![("role", s("object"))],
                    );
                    for (key, value) in entries {
                        let property_id = self.builder.node(
                            NodeKind::Field,
                            key,
                            vec![("name", s(key)), ("owner", s("object"))],
                        );
                        if let Some(property_id) = property_id {
                            self.builder
                                .edge(&object_id, &property_id, EdgeKind::Declares, vec![]);
                            let produced = self.emit_expression(&object_id, value);
                            if let Some(produced) = produced {
                                self.builder.edge(
                                    &produced,
                                    &property_id,
                                    EdgeKind::FlowsTo,
                                    vec![("role", s("initialiser"))],
                                );
                            }
                        }
                    }
                }
                object_id
            }
            Expr::Array(items) => {
                let array_id = self.builder.node(
                    NodeKind::Constant,
                    "array literal",
                    vec![("constant_kind", s("array"))],
                );
                if let Some(array_id) = array_id.clone() {
                    self.builder
                        .edge(scope, &array_id, EdgeKind::Contains, vec![("role", s("array"))]);
                    for item in items {
                        let produced = self.emit_expression(&array_id, item);
                        if let Some(produced) = produced {
                            self.builder.edge(
                                &produced,
                                &array_id,
                                EdgeKind::FlowsTo,
                                vec![("role", s("element"))],
                            );
                        }
                    }
                }
                array_id
            }
            Expr::Assign {
                target,
                value,
                operator,
            } => {
                let produced = self.emit_expression(scope, value);
                let target_id = match &**target {
                    Expr::Ident(name) => match self.lookup(name) {
                        Some(Symbol::Local(id)) => Some(id),
                        _ => None,
                    },
                    _ => None,
                };
                if let (Some(produced), Some(target_id)) = (produced.clone(), target_id.as_ref()) {
                    if produced != *target_id {
                        self.builder.edge(
                            &produced,
                            target_id,
                            EdgeKind::FlowsTo,
                            vec![("role", s(operator))],
                        );
                    }
                }
                produced
            }
            Expr::Binary {
                operator,
                left,
                right,
            }
            | Expr::Logical {
                operator,
                left,
                right,
            } => {
                let _ = self.emit_expression(scope, left);
                let right_value = self.emit_expression(scope, right);
                let statement = self.builder.node(
                    NodeKind::Statement,
                    &format!("{operator} expression"),
                    vec![("kind", s("binary")), ("operator", s(operator))],
                );
                if let (Some(right_value), Some(statement)) = (right_value, statement.as_ref()) {
                    self.builder.edge(
                        &right_value,
                        statement,
                        EdgeKind::FlowsTo,
                        vec![("role", s("operand"))],
                    );
                }
                statement
            }
            Expr::Unary {
                operator,
                argument,
            } => {
                let produced = self.emit_expression(scope, argument);
                let statement = self.builder.node(
                    NodeKind::Statement,
                    &format!("{operator} expression"),
                    vec![("kind", s("unary")), ("operator", s(operator))],
                );
                if let (Some(produced), Some(statement)) = (produced, statement.as_ref()) {
                    self.builder
                        .edge(&produced, statement, EdgeKind::FlowsTo, vec![("role", s("operand"))]);
                }
                statement
            }
            Expr::Conditional {
                test,
                consequent,
                alternate,
            } => {
                let _ = self.emit_expression(scope, test);
                let left = self.emit_expression(scope, consequent);
                let right = self.emit_expression(scope, alternate);
                right.or(left)
            }
            Expr::Sequence(items) => {
                let mut last = None;
                for item in items {
                    last = self.emit_expression(scope, item);
                }
                last
            }
            Expr::Spread(inner) => self.emit_expression(scope, inner),
        }
    }
}

/// Build a program graph from JavaScript source text.
pub fn build(source: &str, name: &str, args: &Json) -> Result<Graph> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(format!("Source text exceeds the {MAX_SOURCE_BYTES} byte cap"));
    }
    let program = parse_program(source)?;
    let requested = text(args, "graph_id");
    let digest = digest(source.as_bytes());
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("module")
        .trim_end_matches(".js")
        .to_string();
    let graph_id = if requested.is_empty() {
        format!("js-{}-{}", base, &digest[..8])
    } else {
        requested.to_string()
    };
    let mut builder = Builder::new(&graph_id, "javascript");
    let module_id = builder
        .node(
            NodeKind::Module,
            &base,
            vec![("name", s(&base)), ("source", s(name))],
        )
        .ok_or_else(|| "JavaScript graph has no room for its module node".to_string())?;
    {
        let mut emitter = Emitter {
            builder: &mut builder,
            module: module_id.clone(),
            scopes: vec![Scope {
                node: module_id.clone(),
                symbols: Vec::new(),
            }],
            classes: Vec::new(),
        };
        emitter.emit_statements(&module_id, &program);
    }
    Ok(builder.finish())
}
