//! Project coordinates from a local pom.xml byte string.
//! A direct `artifactId` or `version` child of the root `project` element is reported when present.
//! Nested coordinates, parent coordinates, and property text are left as written.
//! Dependencies are not resolved. No repository is contacted.

#![cfg_attr(not(test), allow(dead_code))]

use std::fmt::Write as _;

const BYTE_CAP: usize = 1024 * 1024;
const TEXT_CAP: usize = 256;
const NEST_CAP: usize = 32;
const UNRESOLVED: &str = "Dependencies were not resolved.\n";

/// Read project `artifactId` and `version` from pom.xml bytes.
///
/// Only direct children of the root `project` element are coordinates.
/// Text is the element text with surrounding XML whitespace removed.
/// Named entities other than the five predefined XML entities stay unresolved.
/// `${...}` text is not expanded. Dependency, parent, and plugin coordinates are not coordinates of this project.
pub fn package_metadata(bytes: &[u8]) -> String {
    if bytes.len() > BYTE_CAP {
        return note("The pom exceeds the byte cap.");
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let Ok(text) = std::str::from_utf8(bytes) else {
        return note("The pom bytes are not UTF-8.");
    };
    match coordinates(text) {
        Ok((artifact, version)) => render(artifact, version),
        Err(Stop::Malformed) => note("The pom is not well-formed."),
        Err(Stop::NotProject) => note("No project element was present."),
        Err(Stop::Nesting) => note("The pom exceeds the nesting cap."),
    }
}

enum Stop {
    Malformed,
    NotProject,
    Nesting,
}

enum Content {
    Text(String),
    NotText,
    Unresolved,
}

enum Field {
    Absent,
    Empty,
    Value(String),
    Repeated,
    NotText,
    Unresolved,
    TooLong,
}

struct Cursor<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Cursor<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn eat(&mut self, prefix: &str) -> bool {
        if self.starts_with(prefix) {
            self.at += prefix.len();
            true
        } else {
            false
        }
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.at += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if !is_xml_space(ch) {
                break;
            }
            self.at += ch.len_utf8();
        }
    }

    fn skip_until(&mut self, marker: &str) -> Result<(), Stop> {
        match self.rest().find(marker) {
            Some(pos) => {
                self.at += pos + marker.len();
                Ok(())
            }
            None => Err(Stop::Malformed),
        }
    }

    fn skip_misc(&mut self) -> Result<(), Stop> {
        loop {
            self.skip_ws();
            if self.eat("<!--") {
                self.skip_until("-->")?;
                continue;
            }
            if self.eat("<?") {
                if self.xml_target() {
                    return Err(Stop::Malformed);
                }
                self.skip_until("?>")?;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_prolog(&mut self) -> Result<(), Stop> {
        self.skip_ws();
        if self.starts_with("<?xml") {
            self.at += 2;
            self.skip_until("?>")?;
        }
        let mut seen_doctype = false;
        loop {
            self.skip_ws();
            if self.eat("<!--") {
                self.skip_until("-->")?;
                continue;
            }
            if self.eat("<?") {
                if self.xml_target() {
                    return Err(Stop::Malformed);
                }
                self.skip_until("?>")?;
                continue;
            }
            if self.eat("<!DOCTYPE") {
                if seen_doctype {
                    return Err(Stop::Malformed);
                }
                seen_doctype = true;
                self.skip_doctype()?;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_doctype(&mut self) -> Result<(), Stop> {
        let mut quote: Option<char> = None;
        let mut brackets = 0i32;
        loop {
            if quote.is_none() && self.eat("<!--") {
                self.skip_until("-->")?;
                continue;
            }
            if quote.is_none() && self.eat("<?") {
                self.skip_until("?>")?;
                continue;
            }
            let Some(ch) = self.next_char() else {
                return Err(Stop::Malformed);
            };
            if let Some(active) = quote {
                if ch == active {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '[' => brackets += 1,
                ']' => {
                    if brackets == 0 {
                        return Err(Stop::Malformed);
                    }
                    brackets -= 1;
                }
                '>' if brackets == 0 => return Ok(()),
                _ => {}
            }
        }
    }

    fn xml_target(&self) -> bool {
        let head = self.rest().as_bytes();
        if head.len() < 3 || !head[..3].eq_ignore_ascii_case(b"xml") {
            return false;
        }
        !head
            .get(3)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-' | b'.'))
    }

    fn read_name(&mut self) -> Result<String, ()> {
        let Some(first) = self.peek() else {
            return Err(());
        };
        if !is_name_start(first) {
            return Err(());
        }
        let mut name = String::new();
        name.push(first);
        self.at += first.len_utf8();
        while let Some(ch) = self.peek() {
            if !is_name_char(ch) {
                break;
            }
            name.push(ch);
            self.at += ch.len_utf8();
        }
        Ok(name)
    }

    fn read_quoted(&mut self) -> Result<(), ()> {
        let Some(quote) = self.peek() else {
            return Err(());
        };
        if quote != '"' && quote != '\'' {
            return Err(());
        }
        self.at += quote.len_utf8();
        loop {
            let Some(ch) = self.next_char() else {
                return Err(());
            };
            if ch == quote {
                return Ok(());
            }
        }
    }

    fn read_start(&mut self) -> Result<(String, bool), ()> {
        let name = self.read_name()?;
        loop {
            self.skip_ws();
            if self.eat("/>") {
                return Ok((name, true));
            }
            if self.eat(">") {
                return Ok((name, false));
            }
            let _attribute = self.read_name()?;
            self.skip_ws();
            if !self.eat("=") {
                return Err(());
            }
            self.skip_ws();
            self.read_quoted()?;
        }
    }

    fn read_codepoint(&mut self, radix: u32) -> Result<char, Stop> {
        let start = self.at;
        let mut count = 0usize;
        while let Some(ch) = self.peek() {
            if !ch.is_digit(radix) {
                break;
            }
            count += 1;
            if count > 8 {
                return Err(Stop::Malformed);
            }
            self.at += ch.len_utf8();
        }
        if count == 0 || !self.eat(";") {
            return Err(Stop::Malformed);
        }
        let digits = &self.text[start..self.at - 1];
        let value = u32::from_str_radix(digits, radix).map_err(|_| Stop::Malformed)?;
        xml_char(value)
    }

    fn read_reference(&mut self) -> Result<Option<char>, Stop> {
        if self.eat("#x") || self.eat("#X") {
            return Ok(Some(self.read_codepoint(16)?));
        }
        if self.eat("#") {
            return Ok(Some(self.read_codepoint(10)?));
        }
        let name = self.read_name().map_err(|_| Stop::Malformed)?;
        if !self.eat(";") {
            return Err(Stop::Malformed);
        }
        Ok(match name.as_str() {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => None,
        })
    }

    fn finish_element(&mut self, qname: &str, capture: bool, depth: usize) -> Result<Content, Stop> {
        if depth >= NEST_CAP {
            return Err(Stop::Nesting);
        }
        let mut text = String::new();
        let mut textual = true;
        let mut unresolved = false;
        loop {
            if self.eat("</") {
                let end = self.read_name().map_err(|_| Stop::Malformed)?;
                self.skip_ws();
                if end != qname || !self.eat(">") {
                    return Err(Stop::Malformed);
                }
                break;
            }
            if self.eat("<!--") {
                self.skip_until("-->")?;
                continue;
            }
            if self.eat("<![CDATA[") {
                let start = self.at;
                self.skip_until("]]>")?;
                if capture && textual {
                    text.push_str(&self.text[start..self.at - 3]);
                }
                continue;
            }
            if self.eat("<?") {
                if self.xml_target() {
                    return Err(Stop::Malformed);
                }
                self.skip_until("?>")?;
                continue;
            }
            if self.starts_with("<!") {
                return Err(Stop::Malformed);
            }
            if self.eat("<") {
                textual = false;
                let (child, empty) = self.read_start().map_err(|_| Stop::Malformed)?;
                if !empty {
                    let _ = self.finish_element(&child, false, depth + 1)?;
                }
                continue;
            }
            if self.eat("&") {
                match self.read_reference()? {
                    Some(ch) if capture && textual => text.push(ch),
                    Some(_) => {}
                    None => unresolved = true,
                }
                continue;
            }
            let Some(ch) = self.next_char() else {
                return Err(Stop::Malformed);
            };
            if ch == '\0' {
                return Err(Stop::Malformed);
            }
            if capture && textual {
                text.push(ch);
            }
        }
        if !textual {
            return Ok(Content::NotText);
        }
        if unresolved {
            return Ok(Content::Unresolved);
        }
        Ok(Content::Text(text))
    }
}

fn coordinates(text: &str) -> Result<(Field, Field), Stop> {
    let mut cursor = Cursor { text, at: 0 };
    cursor.skip_prolog()?;
    if !cursor.eat("<") {
        return Err(if cursor.rest().is_empty() {
            Stop::NotProject
        } else {
            Stop::Malformed
        });
    }
    let (qname, empty) = cursor.read_start().map_err(|_| Stop::Malformed)?;
    if local_name(&qname) != "project" {
        return Err(Stop::NotProject);
    }
    let mut artifact = Field::Absent;
    let mut version = Field::Absent;
    if !empty {
        loop {
            cursor.skip_misc()?;
            if cursor.eat("</") {
                let end = cursor.read_name().map_err(|_| Stop::Malformed)?;
                cursor.skip_ws();
                if end != qname || !cursor.eat(">") {
                    return Err(Stop::Malformed);
                }
                break;
            }
            if !cursor.eat("<") {
                return Err(Stop::Malformed);
            }
            let (child, child_empty) = cursor.read_start().map_err(|_| Stop::Malformed)?;
            let wanted = matches!(local_name(&child), "artifactId" | "version");
            let content = if child_empty {
                Content::Text(String::new())
            } else {
                cursor.finish_element(&child, wanted, 1)?
            };
            if !wanted {
                continue;
            }
            let slot = if local_name(&child) == "artifactId" {
                &mut artifact
            } else {
                &mut version
            };
            assign(slot, content);
        }
    }
    cursor.skip_misc()?;
    if !cursor.rest().is_empty() {
        return Err(Stop::Malformed);
    }
    Ok((artifact, version))
}

fn assign(slot: &mut Field, content: Content) {
    if !matches!(slot, Field::Absent) {
        *slot = Field::Repeated;
        return;
    }
    *slot = match content {
        Content::NotText => Field::NotText,
        Content::Unresolved => Field::Unresolved,
        Content::Text(raw) => {
            let value = trim_ws(&raw);
            if value.is_empty() {
                Field::Empty
            } else if value.len() > TEXT_CAP {
                Field::TooLong
            } else {
                Field::Value(value.to_string())
            }
        }
    };
}

fn render(artifact: Field, version: Field) -> String {
    let mut out = String::new();
    write_field(&mut out, "artifactId", artifact);
    write_field(&mut out, "version", version);
    out.push_str(UNRESOLVED);
    out
}

fn write_field(out: &mut String, name: &str, field: Field) {
    match field {
        Field::Absent => {
            let _ = writeln!(out, "No {name} element was present.");
        }
        Field::Empty => {
            let _ = writeln!(out, "{name} (empty)");
        }
        Field::Value(value) => {
            let _ = writeln!(out, "{name} {}", show(&value));
        }
        Field::Repeated => {
            let _ = writeln!(out, "The {name} element is repeated.");
        }
        Field::NotText => {
            let _ = writeln!(out, "The {name} element is not text.");
        }
        Field::Unresolved => {
            let _ = writeln!(out, "The {name} element contains an unresolved entity.");
        }
        Field::TooLong => {
            let _ = writeln!(out, "The {name} element exceeds the text cap.");
        }
    }
}

fn note(sentence: &str) -> String {
    format!("{sentence}\n{UNRESOLVED}")
}

fn show(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            ch if ch.is_control() => {
                for escaped in ch.escape_unicode() {
                    out.push(escaped);
                }
            }
            ch => out.push(ch),
        }
    }
    out
}

fn local_name(qname: &str) -> &str {
    match qname.split_once(':') {
        Some((_, local)) if !local.is_empty() => local,
        _ => qname,
    }
}

fn trim_ws(value: &str) -> &str {
    value.trim_matches(is_xml_space)
}

fn is_xml_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn is_name_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == ':' || (!ch.is_ascii() && ch.is_alphabetic())
}

fn is_name_char(ch: char) -> bool {
    is_name_start(ch) || ch.is_ascii_digit() || ch == '-' || ch == '.'
}

fn xml_char(value: u32) -> Result<char, Stop> {
    let Some(ch) = char::from_u32(value) else {
        return Err(Stop::Malformed);
    };
    if ch == '\0'
        || matches!(ch, '\u{1}'..='\u{8}' | '\u{B}' | '\u{C}' | '\u{E}'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}')
    {
        return Err(Stop::Malformed);
    }
    Ok(ch)
}
