//! .ips crash report fields.
//! Process name, exception type, and signal are read from caller-supplied JSON bytes.
//! A field that is absent, null, or not a JSON string stays unavailable.
//! Parsing reads only those bytes. It does not contact a device.
#![cfg_attr(not(test), allow(dead_code))]

const UNAVAILABLE: &str = "unavailable";
const DEPTH_LIMIT: usize = 64;

/// Report process name, exception type, and signal from a local .ips JSON crash report.
///
/// `bytes` are supplied by the caller. No device is contacted.
pub fn apple_crash(bytes: &[u8]) -> String {
    let found = read_fields(bytes);
    format!(
        "Apple .ips crash report. Process name: {}. Exception type: {}. Signal: {}. No device was contacted.",
        display(&found.process_name),
        display(&found.exception_type),
        display(&found.signal)
    )
}

fn display(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or(UNAVAILABLE)
}

struct Found {
    process_name: Option<String>,
    process_rank: u8,
    exception_type: Option<String>,
    signal: Option<String>,
}

fn read_fields(bytes: &[u8]) -> Found {
    let mut parser = Parser {
        input: bytes,
        pos: if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 },
        found: Found {
            process_name: None,
            process_rank: 0,
            exception_type: None,
            signal: None,
        },
    };
    loop {
        parser.skip_ws();
        if parser.pos >= parser.input.len() {
            break;
        }
        if parser.parse_top().is_err() {
            break;
        }
    }
    parser.found
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    found: Found,
}

enum ObjectKind {
    Report,
    Exception,
}

impl<'a> Parser<'a> {
    fn parse_top(&mut self) -> Result<(), ()> {
        self.skip_ws();
        if self.peek() == Some(b'{') {
            self.parse_object(0, true, ObjectKind::Report)
        } else {
            self.parse_value(0)
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), ()> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth, false, ObjectKind::Report),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => {
                self.parse_string(false)?;
                Ok(())
            }
            Some(b't') => self.parse_literal(b"true"),
            Some(b'f') => self.parse_literal(b"false"),
            Some(b'n') => self.parse_literal(b"null"),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(()),
        }
    }

    fn parse_object(&mut self, depth: usize, header: bool, kind: ObjectKind) -> Result<(), ()> {
        if depth >= DEPTH_LIMIT || !self.eat(b'{') {
            return Err(());
        }
        loop {
            self.skip_ws();
            if self.eat(b'}') {
                return Ok(());
            }
            let key = self.parse_string(true)?.ok_or(())?;
            self.skip_ws();
            if !self.eat(b':') {
                return Err(());
            }
            self.skip_ws();
            match kind {
                ObjectKind::Exception => self.parse_exception_field(depth, &key)?,
                ObjectKind::Report => self.parse_report_field(depth, header, &key)?,
            }
            self.skip_ws();
            if self.eat(b',') {
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    return Err(());
                }
                continue;
            }
            if self.eat(b'}') {
                return Ok(());
            }
            return Err(());
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), ()> {
        if depth >= DEPTH_LIMIT || !self.eat(b'[') {
            return Err(());
        }
        loop {
            self.skip_ws();
            if self.eat(b']') {
                return Ok(());
            }
            self.parse_value(depth + 1)?;
            self.skip_ws();
            if self.eat(b',') {
                self.skip_ws();
                if self.peek() == Some(b']') {
                    return Err(());
                }
                continue;
            }
            if self.eat(b']') {
                return Ok(());
            }
            return Err(());
        }
    }

    fn parse_report_field(&mut self, depth: usize, header: bool, key: &str) -> Result<(), ()> {
        if key == "exception" && self.peek() == Some(b'{') {
            return self.parse_object(depth + 1, false, ObjectKind::Exception);
        }
        let rank = match key {
            "procName" => Some(4),
            "proc_name" => Some(3),
            "app_name" if header => Some(2),
            "name" if header => Some(1),
            _ => None,
        };
        if rank.is_some() && self.peek() == Some(b'"') {
            if let Some(text) = self.parse_string(true)? {
                if let Some(rank) = rank {
                    self.set_process(rank, text);
                }
            }
            return Ok(());
        }
        self.parse_value(depth + 1)
    }

    fn parse_exception_field(&mut self, depth: usize, key: &str) -> Result<(), ()> {
        let want_type = key == "type" && self.found.exception_type.is_none();
        let want_signal = key == "signal" && self.found.signal.is_none();
        if (want_type || want_signal) && self.peek() == Some(b'"') {
            if let Some(text) = self.parse_string(true)? {
                if !text.is_empty() {
                    if want_type {
                        self.found.exception_type = Some(text);
                    } else {
                        self.found.signal = Some(text);
                    }
                }
            }
            return Ok(());
        }
        self.parse_value(depth + 1)
    }

    fn set_process(&mut self, rank: u8, text: String) {
        if text.is_empty() || rank <= self.found.process_rank {
            return;
        }
        self.found.process_rank = rank;
        self.found.process_name = Some(text);
    }

    fn parse_string(&mut self, capture: bool) -> Result<Option<String>, ()> {
        if !self.eat(b'"') {
            return Err(());
        }
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(())?;
            if byte == b'"' {
                self.pos += 1;
                break;
            }
            if byte == b'\\' {
                self.pos += 1;
                let escaped = self.peek().ok_or(())?;
                self.pos += 1;
                if capture {
                    match escaped {
                        b'"' | b'\\' | b'/' => out.push(escaped as char),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => self.push_unicode(&mut out)?,
                        _ => return Err(()),
                    }
                } else if escaped == b'u' {
                    self.hex4()?;
                } else if !matches!(escaped, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                    return Err(());
                }
                continue;
            }
            if byte < 0x20 {
                return Err(());
            }
            let width = utf8_width(byte)?;
            if self.pos + width > self.input.len() {
                return Err(());
            }
            let slice = &self.input[self.pos..self.pos + width];
            let text = std::str::from_utf8(slice).map_err(|_| ())?;
            if capture {
                out.push_str(text);
            }
            self.pos += width;
        }
        Ok(if capture { Some(out) } else { None })
    }

    fn push_unicode(&mut self, out: &mut String) -> Result<(), ()> {
        let unit = self.hex4()? as u32;
        if (0xD800..=0xDBFF).contains(&unit) {
            let saved = self.pos;
            if self.peek() == Some(b'\\') {
                self.pos += 1;
                if self.peek() == Some(b'u') {
                    self.pos += 1;
                    let low = self.hex4()? as u32;
                    if (0xDC00..=0xDFFF).contains(&low) {
                        let scalar = 0x10000 + (((unit - 0xD800) << 10) | (low - 0xDC00));
                        out.push(char::from_u32(scalar).unwrap_or('\u{FFFD}'));
                        return Ok(());
                    }
                }
            }
            self.pos = saved;
            out.push('\u{FFFD}');
            return Ok(());
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            out.push('\u{FFFD}');
            return Ok(());
        }
        out.push(char::from_u32(unit).unwrap_or('\u{FFFD}'));
        Ok(())
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        if self.pos + 4 > self.input.len() {
            return Err(());
        }
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = match self.input[self.pos] {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(()),
            };
            self.pos += 1;
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<(), ()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn parse_literal(&mut self, literal: &[u8]) -> Result<(), ()> {
        let end = self.pos.checked_add(literal.len()).ok_or(())?;
        if self.input.len() < end || &self.input[self.pos..end] != literal {
            return Err(());
        }
        if matches!(
            self.input.get(end).copied(),
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
        ) {
            return Err(());
        }
        self.pos = end;
        Ok(())
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
}

fn utf8_width(lead: u8) -> Result<usize, ()> {
    if lead < 0x80 {
        Ok(1)
    } else if lead & 0xE0 == 0xC0 {
        Ok(2)
    } else if lead & 0xF0 == 0xE0 {
        Ok(3)
    } else if lead & 0xF8 == 0xF0 {
        Ok(4)
    } else {
        Err(())
    }
}
