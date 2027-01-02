//! Embedded cargo-auditable crate names.
//! The marker is the `.dep-v0` section name.
//! When that marker is present, crate names are read from the cargo-auditable
//! JSON object in the byte slice. The object is the `packages` array of
//! `name`, `version`, and `source` records.
//! When the marker is absent, the dependency list was not present.
//! The binary is not executed.
#![cfg_attr(not(test), allow(dead_code))]

use std::fmt::Write as _;

const MARKER: &[u8] = b".dep-v0";
const SHOWN: usize = 64;
const DEPTH_LIMIT: usize = 8;
const STRING_LIMIT: usize = 4096;
const SPAN_LIMIT: usize = 1024 * 1024;
const ATTEMPTS: usize = 1024;
const ABSENT: &str = "The dependency list was not present.\nThe binary was not executed.";
const UNREADABLE: &str = "The dependency list was not readable.\nThe binary was not executed.";
const NONE_LISTED: &str = "No crate names were listed.\nThe binary was not executed.";
const NOT_EXECUTED: &str = "The binary was not executed.";

struct Names {
    values: Vec<String>,
    omitted: bool,
}

/// List crate names from an embedded cargo-auditable JSON object.
/// The byte slice is not executed.
pub fn rust_audit(bytes: &[u8]) -> String {
    if bytes.windows(MARKER.len()).all(|window| window != MARKER) {
        return ABSENT.to_string();
    }
    match audit_names(bytes) {
        Some(names) => format_names(&names),
        None => UNREADABLE.to_string(),
    }
}

fn format_names(names: &Names) -> String {
    if names.values.is_empty() {
        return NONE_LISTED.to_string();
    }
    let mut out = String::new();
    for (index, name) in names.values.iter().enumerate() {
        let _ = writeln!(out, "crate {index} {name}");
    }
    if names.omitted {
        let _ = writeln!(out, "Further crate names were omitted.");
    }
    out.push_str(NOT_EXECUTED);
    out
}

fn audit_names(bytes: &[u8]) -> Option<Names> {
    let mut attempts = 0usize;
    let mut index = 0usize;
    while index < bytes.len() && attempts < ATTEMPTS {
        if bytes[index] != b'{' {
            index += 1;
            continue;
        }
        let mut next = index + 1;
        while next < bytes.len() && is_ws(bytes[next]) {
            next += 1;
        }
        if next < bytes.len() && (bytes[next] == b'"' || bytes[next] == b'}') {
            attempts += 1;
            if let Some(names) = parse_at(bytes, index) {
                return Some(names);
            }
        }
        index += 1;
    }
    None
}

fn parse_at(bytes: &[u8], at: usize) -> Option<Names> {
    let end = at.saturating_add(SPAN_LIMIT).min(bytes.len());
    let mut cur = Cur {
        bytes,
        at,
        end,
        depth: 0,
    };
    cur.parse_audit_object()
}

struct Cur<'a> {
    bytes: &'a [u8],
    at: usize,
    end: usize,
    depth: usize,
}

impl Cur<'_> {
    fn parse_audit_object(&mut self) -> Option<Names> {
        self.expect(b'{')?;
        self.enter()?;
        let mut names = None;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            return None;
        }
        loop {
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            if key == "packages" {
                if names.is_some() {
                    return None;
                }
                names = Some(self.parse_packages()?);
            } else {
                self.skip_value()?;
            }
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.bump()?;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return None;
                    }
                }
                b'}' => {
                    self.bump()?;
                    self.leave();
                    return names;
                }
                _ => return None,
            }
        }
    }

    fn parse_packages(&mut self) -> Option<Names> {
        self.skip_ws();
        self.expect(b'[')?;
        self.enter()?;
        let mut names = Names {
            values: Vec::new(),
            omitted: false,
        };
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump()?;
            self.leave();
            return Some(names);
        }
        loop {
            if names.values.len() >= SHOWN {
                names.omitted = true;
                self.skip_value()?;
            } else if let Some(name) = self.parse_package()? {
                names.values.push(name);
            }
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.bump()?;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        return None;
                    }
                }
                b']' => {
                    self.bump()?;
                    self.leave();
                    return Some(names);
                }
                _ => return None,
            }
        }
    }

    fn parse_package(&mut self) -> Option<Option<String>> {
        self.skip_ws();
        self.expect(b'{')?;
        self.enter()?;
        let mut name = None;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump()?;
            self.leave();
            return Some(None);
        }
        loop {
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            if key == "name" && name.is_none() {
                let value = self.parse_string()?;
                name = Some(display_name(&value));
            } else {
                self.skip_value()?;
            }
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.bump()?;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return None;
                    }
                }
                b'}' => {
                    self.bump()?;
                    self.leave();
                    return Some(name);
                }
                _ => return None,
            }
        }
    }

    fn skip_value(&mut self) -> Option<()> {
        self.skip_ws();
        match self.peek()? {
            b'{' | b'[' => self.skip_container(),
            b'"' => {
                self.parse_string()?;
                Some(())
            }
            b't' => self.take_exact(b"true"),
            b'f' => self.take_exact(b"false"),
            b'n' => self.take_exact(b"null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn skip_container(&mut self) -> Option<()> {
        let open = self.bump()?;
        let close = match open {
            b'{' => b'}',
            b'[' => b']',
            _ => return None,
        };
        self.enter()?;
        self.skip_ws();
        if self.peek() == Some(close) {
            self.bump()?;
            self.leave();
            return Some(());
        }
        loop {
            if open == b'{' {
                self.parse_string()?;
                self.skip_ws();
                self.expect(b':')?;
            }
            self.skip_value()?;
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.bump()?;
                    self.skip_ws();
                    if self.peek() == Some(close) {
                        return None;
                    }
                }
                found if found == close => {
                    self.bump()?;
                    self.leave();
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.bump()?;
        }
        match self.peek()? {
            b'0' => {
                self.bump()?;
            }
            b'1'..=b'9' => {
                self.bump()?;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump()?;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.bump()?;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump()?;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump()?;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump()?;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump()?;
            }
        }
        Some(())
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            if out.len() > STRING_LIMIT {
                return None;
            }
            match self.bump()? {
                b'"' => return Some(out),
                b'\\' => self.push_escape(&mut out)?,
                byte if byte < 0x20 => return None,
                byte if byte < 0x80 => out.push(byte as char),
                byte => self.push_utf8(byte, &mut out)?,
            }
        }
    }

    fn push_escape(&mut self, out: &mut String) -> Option<()> {
        match self.bump()? {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let unit = self.hex4()?;
                let code = if (0xD800..=0xDBFF).contains(&unit) {
                    self.expect(b'\\')?;
                    self.expect(b'u')?;
                    let low = self.hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return None;
                    }
                    0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00))
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    return None;
                } else {
                    unit as u32
                };
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
        Some(())
    }

    fn push_utf8(&mut self, first: u8, out: &mut String) -> Option<()> {
        let width = match first {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return None,
        };
        let mut buf = [0u8; 4];
        buf[0] = first;
        for slot in &mut buf[1..width] {
            *slot = self.bump()?;
        }
        let text = std::str::from_utf8(&buf[..width]).ok()?;
        if text.chars().count() != 1 {
            return None;
        }
        out.push_str(text);
        Some(())
    }

    fn hex4(&mut self) -> Option<u16> {
        let mut unit = 0u16;
        for _ in 0..4 {
            let digit = match self.bump()? {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            unit = (unit << 4) | u16::from(digit);
        }
        Some(unit)
    }

    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        if self.depth > DEPTH_LIMIT {
            None
        } else {
            Some(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(byte) if is_ws(byte)) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        if self.at >= self.end {
            return None;
        }
        self.bytes.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn expect(&mut self, wanted: u8) -> Option<()> {
        if self.bump()? == wanted {
            Some(())
        } else {
            None
        }
    }

    fn take_exact(&mut self, literal: &[u8]) -> Option<()> {
        let end = self.at.checked_add(literal.len())?;
        if end > self.end || &self.bytes[self.at..end] != literal {
            return None;
        }
        self.at = end;
        Some(())
    }
}

fn is_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn display_name(value: &str) -> String {
    if value.is_empty() {
        return "(empty)".to_string();
    }
    let mut out = String::new();
    let mut count = 0usize;
    for ch in value.chars() {
        if count == 128 {
            out.push('…');
            break;
        }
        count += 1;
        if ch == '\n' || ch == '\r' {
            out.push(' ');
        } else if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}
