//! Apple kernelcache inspection (Apple remainder cluster).
//!
//! A kernelcache is an Apple container (IMG4/IM4P) around a prelinked
//! Mach-O. The IM4P payload is either a plaintext complzss stream (expanded
//! by the shared container bridge in `apple_img4`, which is suffix-tolerant
//! because real kernelcache IM4Ps pad the declared compressed stream) or AES
//! ciphertext behind a keybag, reported here as an encryption state. The
//! expanded Mach-O carries its kext table in the `__info` section of its
//! `__PRELINK_INFO` segment (older builds use a `__PRELINK` segment): an XML
//! property list without a `<plist>` wrapper, spelling integers in
//! hexadecimal and deduplicating values through `ID`/`IDREF` attributes.
//! Newer builds store a dictionary with a `_PrelinkInfoDictionary` key;
//! older builds store a bare array of kext records. Both shapes are read
//! here, and the reference form is resolved rather than dropped.
//!
//! The reader is bounded end to end: every walk is clamped to its containing
//! range and to a record cap, and every unsampleable or unsupported form is
//! reported as an honest limitation instead of being guessed at.

use super::*;
use crate::Json::{self, Arr, Bool, Num, Obj, Str};
use std::collections::{BTreeMap, BTreeSet};

/// Largest container file read into memory for inspection.
const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXPANDED_DEFAULT: u64 = 512 * 1024 * 1024;
const MAX_KEY_BYTES: usize = 32;
/// Cap on the kext records enumerated from the prelink information plist.
const MAX_KEXT_ENTRIES: usize = 2048;
/// Cap on load commands walked in the expanded Mach-O.
const MAX_LOAD_COMMANDS: u32 = 8192;
/// Cap on sections collected from one segment command.
const MAX_SECTIONS_PER_SEGMENT: usize = 1024;
/// Cap on fat slices listed for a universal image.
const MAX_FAT_SLICES: usize = 64;
/// Nesting cap of the prelink property list reader.
const MAX_PRELINK_DEPTH: usize = 64;
/// Element cap of the prelink property list reader.
const MAX_PRELINK_ELEMENTS: usize = 1_000_000;

const MH_MAGIC_64LE: u32 = 0xFEEDFACF;
const MH_MAGIC_32LE: u32 = 0xFEEDFACE;
const MH_MAGIC_64BE: u32 = 0xCFFAEDFE;
const MH_MAGIC_32BE: u32 = 0xCEFAEDFE;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;

struct MachoSection {
    name: String,
    addr: u64,
    size: u64,
    offset: u64,
}

struct MachoSegment {
    name: String,
    sections: Vec<MachoSection>,
    truncated: bool,
}

struct MachoImage {
    magic: u32,
    is64: bool,
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
    ncmds: u32,
    sizeofcmds: u32,
    segments: Vec<MachoSegment>,
    walked: usize,
    walk_complete: bool,
}

fn cstr(bytes: &[u8], at: usize, max: usize) -> String {
    let end = (at + max).min(bytes.len());
    let slice = &bytes[at..end];
    let end = slice.iter().position(|byte| *byte == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn read_section(bytes: &[u8], at: usize, is64: bool, be: bool) -> Option<MachoSection> {
    let need = if is64 { 52 } else { 44 };
    if at + need > bytes.len() {
        return None;
    }
    let read32 = |off: usize| -> u32 {
        let raw = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
        if be { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) }
    };
    let read64 = |off: usize| -> u64 {
        let raw = [
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ];
        if be { u64::from_be_bytes(raw) } else { u64::from_le_bytes(raw) }
    };
    let (addr, size, offset) = if is64 {
        (read64(at + 32), read64(at + 40), u64::from(read32(at + 48)))
    } else {
        (
            u64::from(read32(at + 32)),
            u64::from(read32(at + 36)),
            u64::from(read32(at + 40)),
        )
    };
    Some(MachoSection {
        name: cstr(bytes, at, 16),
        addr,
        size,
        offset,
    })
}

fn read_segment_sections(
    bytes: &[u8],
    at: usize,
    stride: usize,
    nsects: usize,
    is64: bool,
    be: bool,
) -> (Vec<MachoSection>, bool) {
    let mut sections = Vec::new();
    let mut truncated = nsects > MAX_SECTIONS_PER_SEGMENT;
    for index in 0..nsects.min(MAX_SECTIONS_PER_SEGMENT) {
        match read_section(bytes, at + index * stride, is64, be) {
            Some(section) => sections.push(section),
            None => {
                truncated = true;
                break;
            }
        }
    }
    (sections, truncated)
}

/// Parse a thin (single-architecture) Mach-O image. Every read is clamped to
/// the payload; a walk that runs out of room stops and says so.
fn parse_thin_macho(bytes: &[u8]) -> Result<MachoImage> {
    if bytes.len() < 28 {
        return Err("the image is too short to carry a Mach-O header".into());
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let (is64, be) = match magic {
        MH_MAGIC_64LE => (true, false),
        MH_MAGIC_32LE => (false, false),
        MH_MAGIC_64BE => (true, true),
        MH_MAGIC_32BE => (false, true),
        other => {
            return Err(format!(
                "the image does not start with a Mach-O magic ({other:#010x})"
            ))
        }
    };
    let word = |at: usize| -> u32 {
        if at + 4 > bytes.len() {
            return 0;
        }
        let raw = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        if be { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) }
    };
    let header_len = if is64 { 32 } else { 28 };
    if bytes.len() < header_len {
        return Err("the Mach-O header is truncated".into());
    }
    let cputype = word(4);
    let cpusubtype = word(8);
    let filetype = word(12);
    let ncmds = word(16);
    let sizeofcmds = word(20);
    let mut segments = Vec::new();
    let mut walked = 0usize;
    let mut off = header_len;
    for _ in 0..ncmds.min(MAX_LOAD_COMMANDS) {
        if off + 8 > bytes.len() {
            break;
        }
        let cmd = word(off);
        let cmdsize = word(off + 4) as usize;
        if cmdsize < 8 || off + cmdsize > bytes.len() {
            break;
        }
        match cmd {
            LC_SEGMENT_64 if cmdsize >= 72 => {
                let name = cstr(bytes, off + 8, 16);
                let nsects = word(off + 64) as usize;
                let (sections, truncated) =
                    read_segment_sections(bytes, off + 72, 80, nsects, true, be);
                segments.push(MachoSegment { name, sections, truncated });
            }
            LC_SEGMENT if cmdsize >= 56 => {
                let name = cstr(bytes, off + 8, 16);
                let nsects = word(off + 48) as usize;
                let (sections, truncated) =
                    read_segment_sections(bytes, off + 56, 68, nsects, false, be);
                segments.push(MachoSegment { name, sections, truncated });
            }
            _ => {}
        }
        off += cmdsize;
        walked += 1;
    }
    Ok(MachoImage {
        magic,
        is64,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        segments,
        walked,
        walk_complete: walked as u32 >= ncmds,
    })
}

/// Parse the Mach-O payload. A fat universal image is accepted and its first
/// slice is parsed; every other form is refused with an honest error. The
/// second result element carries report lines about the universal form.
fn parse_macho(bytes: &[u8]) -> Result<(MachoImage, Vec<String>)> {
    if bytes.len() < 4 {
        return Err("the payload is too short to carry a Mach-O header".into());
    }
    if bytes[..4] == [0xCA, 0xFE, 0xBA, 0xBE] || bytes[..4] == [0xCA, 0xFE, 0xBA, 0xBF] {
        return parse_fat_macho(bytes);
    }
    Ok((parse_thin_macho(bytes)?, Vec::new()))
}

fn parse_fat_macho(bytes: &[u8]) -> Result<(MachoImage, Vec<String>)> {
    let fat64 = bytes[3] == 0xBF;
    let mut notes = Vec::new();
    if bytes.len() < 8 {
        return Err("the fat header is truncated".into());
    }
    let count = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if count == 0 {
        return Err("the fat header names no slices".into());
    }
    let stride = if fat64 { 32 } else { 20 };
    if count > MAX_FAT_SLICES {
        notes.push(format!(
            "the fat header names {count} slices; only the first {MAX_FAT_SLICES} were listed"
        ));
    }
    if 8 + stride > bytes.len() {
        return Err("the first fat slice record is truncated".into());
    }
    let cputype = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let cpusubtype = u32::from_be_bytes(bytes[12..16].try_into().unwrap());
    notes.push(format!(
        "fat Mach-O universal image with {count} slices; the first slice (cputype {cputype:#x}, cpusubtype {cpusubtype:#x}) was parsed"
    ));
    let (offset, size) = if fat64 {
        (
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        )
    } else {
        (
            u64::from(u32::from_be_bytes(bytes[16..20].try_into().unwrap())),
            u64::from(u32::from_be_bytes(bytes[20..24].try_into().unwrap())),
        )
    };
    let start = offset as usize;
    let end = start.saturating_add(size as usize);
    if end > bytes.len() {
        notes.push(format!(
            "the first fat slice of {size} bytes at {offset} extends past the payload; it was clamped"
        ));
    }
    let end = end.min(bytes.len());
    if start >= end {
        return Err("the first fat slice is empty".into());
    }
    Ok((parse_thin_macho(&bytes[start..end])?, notes))
}

fn macho_magic_name(magic: u32) -> &'static str {
    match magic {
        MH_MAGIC_64LE => "MH_MAGIC_64LE",
        MH_MAGIC_32LE => "MH_MAGIC_32LE",
        MH_MAGIC_64BE => "MH_MAGIC_64BE",
        MH_MAGIC_32BE => "MH_MAGIC_32BE",
        _ => "unknown",
    }
}

fn macho_filetype_name(filetype: u32) -> &'static str {
    match filetype {
        1 => "MH_OBJECT",
        2 => "MH_EXECUTE",
        3 => "MH_FVMLIB",
        4 => "MH_CORE",
        5 => "MH_PRELOAD",
        6 => "MH_DYLIB",
        7 => "MH_DYLINKER",
        8 => "MH_BUNDLE",
        9 => "MH_DYLIB_STUB",
        10 => "MH_DSYM",
        11 => "MH_KEXTBOT",
        12 => "MH_FILESET",
        _ => "unknown",
    }
}

/// Locate the prelink information section: a section named `__info`,
/// preferring one inside a `__PRELINK*` or `__PLK*` segment.
fn find_prelink_section(image: &MachoImage) -> Option<(&MachoSegment, &MachoSection)> {
    for segment in &image.segments {
        if !(segment.name.starts_with("__PRELINK") || segment.name.starts_with("__PLK")) {
            continue;
        }
        for section in &segment.sections {
            if section.name == "__info" {
                return Some((segment, section));
            }
        }
    }
    for segment in &image.segments {
        for section in &segment.sections {
            if section.name == "__info" {
                return Some((segment, section));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The prelink information property list.
//
// The shared plist reader requires a `<plist>` document element and rejects
// the empty `<integer IDREF="..."/>` form the prelink information uses, so
// this file carries its own bounded reader for the prelink dialect: XML
// without the wrapper, hexadecimal integers, and ID/IDREF value deduplication
// whose references are resolved rather than dropped.
// ---------------------------------------------------------------------------

struct PrelinkDocument {
    value: Json,
    format: &'static str,
    replaced: usize,
    resolved: usize,
}

struct PrelinkParser<'a> {
    text: &'a str,
    pos: usize,
    ids: BTreeMap<String, Json>,
    depth: usize,
    elements: usize,
    replaced: usize,
    resolved: usize,
}

fn decode_prelink_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(position) = rest.find('&') {
        out.push_str(&rest[..position]);
        rest = &rest[position + 1..];
        let consumed = match rest.find(';') {
            Some(end) => {
                let decoded = match &rest[..end] {
                    "amp" => Some("&"),
                    "lt" => Some("<"),
                    "gt" => Some(">"),
                    "quot" => Some("\""),
                    "apos" => Some("'"),
                    _ => None,
                };
                match decoded {
                    Some(value) => out.push_str(value),
                    None => out.push('&'),
                }
                end + 1
            }
            None => {
                out.push('&');
                0
            }
        };
        rest = &rest[consumed..];
    }
    out.push_str(rest);
    out
}

fn normalize_prelink_integer(text: &str) -> Result<String> {
    let trimmed = text.trim();
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => match trimmed.strip_prefix('+') {
            Some(rest) => (false, rest),
            None => (false, trimmed),
        },
    };
    if digits.is_empty() {
        return Err(format!("the integer element holds no value ({trimmed})"));
    }
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16)
            .map_err(|_| format!("the integer {trimmed} is not valid hexadecimal"))?
    } else {
        u128::from_str_radix(digits, 10)
            .map_err(|_| format!("the integer {trimmed} is not valid decimal"))?
    };
    let mut out = value.to_string();
    if negative {
        out.insert(0, '-');
    }
    Ok(out)
}

impl<'a> PrelinkParser<'a> {
    fn skip_space(&mut self) {
        while self.pos < self.text.len() {
            let ch = self.text[self.pos..].chars().next().unwrap();
            if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn tag_name(&mut self, label: &str) -> Result<String> {
        let start = self.pos;
        while self.pos < self.text.len() {
            let ch = self.text[self.pos..].chars().next().unwrap();
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == ':' || ch == '.' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(format!("expected a {label} name"));
        }
        Ok(self.text[start..self.pos].to_string())
    }

    fn attribute_value(&mut self) -> Result<String> {
        let quote = self
            .text
            .get(self.pos..self.pos + 1)
            .and_then(|chunk| chunk.chars().next())
            .ok_or("the attribute value is unterminated")?;
        if quote != '"' && quote != '\'' {
            return Err("an attribute value must be quoted".into());
        }
        self.pos += quote.len_utf8();
        let end = self.text[self.pos..]
            .find(quote)
            .ok_or("the attribute value is unterminated")?;
        let raw = &self.text[self.pos..self.pos + end];
        if raw.contains('<') {
            return Err("an attribute value contains '<'".into());
        }
        self.pos += end + quote.len_utf8();
        Ok(raw.to_string())
    }

    /// Parse the attributes of an open tag. Returns the ID and IDREF values
    /// (when present) and whether the tag closed itself.
    fn tag_attributes(&mut self) -> Result<(Option<String>, Option<String>, bool)> {
        let mut id = None;
        let mut idref = None;
        let mut seen = BTreeSet::new();
        loop {
            self.skip_space();
            if self.pos >= self.text.len() {
                return Err("the element tag was never closed".into());
            }
            if self.text[self.pos..].starts_with("/>") {
                self.pos += 2;
                return Ok((id, idref, true));
            }
            if self.text[self.pos..].starts_with('>') {
                self.pos += 1;
                return Ok((id, idref, false));
            }
            let name = self.tag_name("attribute")?;
            self.skip_space();
            if !self.text[self.pos..].starts_with('=') {
                return Err(format!("expected '=' after the attribute {name}"));
            }
            self.pos += 1;
            self.skip_space();
            let value = self.attribute_value()?;
            if !seen.insert(name.clone()) {
                return Err(format!("duplicate attribute {name}"));
            }
            match name.as_str() {
                "ID" => id = Some(value),
                "IDREF" => idref = Some(value),
                _ => {}
            }
        }
    }

    fn close_tag(&mut self, name: &str, self_closing: bool) -> Result<()> {
        if self_closing {
            return Ok(());
        }
        let end = format!("</{name}>");
        if !self.text[self.pos..].starts_with(&end) {
            let found: String = self.text[self.pos..].chars().take(32).collect();
            return Err(format!("expected {end}, found {found}"));
        }
        self.pos += end.len();
        Ok(())
    }

    fn scalar_text(&mut self, name: &str, self_closing: bool) -> Result<String> {
        if self_closing {
            return Ok(String::new());
        }
        let mut out = String::new();
        while self.pos < self.text.len() && !self.text[self.pos..].starts_with('<') {
            let ch = self.text[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            out.push(ch);
        }
        let decoded = decode_prelink_entities(&out);
        self.close_tag(name, false)?;
        Ok(decoded)
    }

    fn value(&mut self) -> Result<Json> {
        self.skip_space();
        if self.pos >= self.text.len() {
            return Err("the prelink property list ended inside a value".into());
        }
        if !self.text[self.pos..].starts_with('<') {
            return Err("expected a property list element".into());
        }
        self.element()
    }

    fn dict_key(&mut self) -> Result<String> {
        self.pos += 1;
        let name = self.tag_name("element")?;
        if name != "key" {
            return Err(format!(
                "a dict entry must start with a key element, found {name}"
            ));
        }
        let (_id, _idref, self_closing) = self.tag_attributes()?;
        self.scalar_text("key", self_closing)
    }

    fn dict_value(&mut self, self_closing: bool) -> Result<Json> {
        if self_closing {
            return Ok(Obj(JsonObject::new()));
        }
        self.depth += 1;
        if self.depth > MAX_PRELINK_DEPTH {
            self.depth -= 1;
            return Err(format!(
                "the prelink property list exceeds {MAX_PRELINK_DEPTH} nesting levels"
            ));
        }
        let mut map = JsonObject::new();
        loop {
            self.skip_space();
            if self.pos >= self.text.len() {
                self.depth -= 1;
                return Err("the dict element was never closed".into());
            }
            if self.text[self.pos..].starts_with("</dict>") {
                self.pos += "</dict>".len();
                break;
            }
            if !self.text[self.pos..].starts_with('<') {
                self.depth -= 1;
                return Err("expected a key element inside a dict".into());
            }
            let key = self.dict_key()?;
            if map.contains_key(&key) {
                self.replaced += 1;
            }
            let value = self.value()?;
            map.insert(key, value);
        }
        self.depth -= 1;
        Ok(Obj(map))
    }

    fn array_value(&mut self, self_closing: bool) -> Result<Json> {
        if self_closing {
            return Ok(Arr(Vec::new()));
        }
        self.depth += 1;
        if self.depth > MAX_PRELINK_DEPTH {
            self.depth -= 1;
            return Err(format!(
                "the prelink property list exceeds {MAX_PRELINK_DEPTH} nesting levels"
            ));
        }
        let mut items = Vec::new();
        loop {
            self.skip_space();
            if self.pos >= self.text.len() {
                self.depth -= 1;
                return Err("the array element was never closed".into());
            }
            if self.text[self.pos..].starts_with("</array>") {
                self.pos += "</array>".len();
                break;
            }
            if !self.text[self.pos..].starts_with('<') {
                self.depth -= 1;
                return Err("expected an element inside an array".into());
            }
            items.push(self.value()?);
        }
        self.depth -= 1;
        Ok(Arr(items))
    }

    fn element(&mut self) -> Result<Json> {
        self.elements += 1;
        if self.elements > MAX_PRELINK_ELEMENTS {
            return Err("the prelink property list exceeds the element cap".into());
        }
        self.pos += 1;
        let name = self.tag_name("element")?;
        let (id, idref, self_closing) = self.tag_attributes()?;
        if let Some(idref) = idref {
            if !self_closing {
                return Err(format!(
                    "the {name} element carries an IDREF and children; only the empty form is defined"
                ));
            }
            match self.ids.get(&idref) {
                Some(value) => {
                    self.resolved += 1;
                    return Ok(value.clone());
                }
                None => {
                    return Err(format!(
                        "the IDREF {idref} of the {name} element has no definition"
                    ))
                }
            }
        }
        let value = match name.as_str() {
            "dict" => self.dict_value(self_closing)?,
            "array" => self.array_value(self_closing)?,
            "key" | "string" | "data" | "date" => {
                let text = self.scalar_text(&name, self_closing)?;
                Str(text)
            }
            "integer" => {
                if self_closing {
                    return Err("an empty integer element carries no value".into());
                }
                let text = self.scalar_text("integer", false)?;
                Num(normalize_prelink_integer(&text)?)
            }
            "real" => {
                if self_closing {
                    return Err("an empty real element carries no value".into());
                }
                let text = self.scalar_text("real", false)?;
                Num(text.trim().to_string())
            }
            "true" => {
                self.close_tag("true", self_closing)?;
                Bool(true)
            }
            "false" => {
                self.close_tag("false", self_closing)?;
                Bool(false)
            }
            other => return Err(format!("unsupported prelink property list element {other}")),
        };
        if let Some(id) = id {
            self.ids.insert(id, value.clone());
        }
        Ok(value)
    }
}

fn parse_prelink_plist(text: &str) -> Result<PrelinkDocument> {
    let mut parser = PrelinkParser {
        text,
        pos: 0,
        ids: BTreeMap::new(),
        depth: 0,
        elements: 0,
        replaced: 0,
        resolved: 0,
    };
    let value = parser.value()?;
    parser.skip_space();
    if parser.pos != parser.text.len() {
        return Err("trailing data after the prelink property list".into());
    }
    Ok(PrelinkDocument {
        value,
        format: "xml (prelink dialect)",
        replaced: parser.replaced,
        resolved: parser.resolved,
    })
}

/// Read the `__info` region. Binary property lists go through the shared
/// reader; the prelink XML dialect is read here. Trailing NUL padding inside
/// the section is fill, not document content.
fn parse_prelink_info(region: &[u8]) -> Result<(PrelinkDocument, Vec<String>)> {
    let is_fill =
        |byte: u8| byte == 0 || byte == b' ' || byte == b'\t' || byte == b'\r' || byte == b'\n';
    let start = region
        .iter()
        .position(|byte| !is_fill(*byte))
        .unwrap_or(region.len());
    let end = region
        .iter()
        .rposition(|byte| !is_fill(*byte))
        .map(|position| position + 1)
        .unwrap_or(start);
    if start >= end {
        return Err("the prelink information section is empty".into());
    }
    let trimmed = &region[start..end];
    if trimmed.starts_with(b"bplist") {
        let parsed = crate::plist::parse_plist(trimmed)?;
        return Ok((
            PrelinkDocument {
                value: parsed.value,
                format: parsed.format,
                replaced: 0,
                resolved: 0,
            },
            parsed.limitations,
        ));
    }
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| "the prelink information is not valid UTF-8".to_string())?;
    Ok((parse_prelink_plist(text)?, Vec::new()))
}

/// Split a parsed prelink plist into kext records. Newer builds wrap the
/// records in a `_PrelinkInfoDictionary` array; older builds store a bare
/// array. The second result element names the layout that was found.
fn kext_entries(value: &Json) -> Result<(Vec<Json>, &'static str)> {
    if let Obj(map) = value {
        if let Some(field) = map.get("_PrelinkInfoDictionary") {
            if let Ok(items) = field.array() {
                return Ok((items.clone(), "prelink_info_dictionary"));
            }
        }
    }
    if let Arr(items) = value {
        return Ok((items.clone(), "bare_array"));
    }
    Err(
        "the property list carries neither a _PrelinkInfoDictionary array nor a bare array of \
         records"
            .into(),
    )
}

fn field_text(entry: &Json, key: &str) -> String {
    match entry.get(key) {
        Ok(Str(text)) => text.clone(),
        _ => "(none)".into(),
    }
}

fn field_number(entry: &Json, key: &str, hex: bool) -> String {
    match entry.get(key) {
        Ok(Num(text)) => match text.parse::<u128>() {
            Ok(value) if hex => format!("{value:#x}"),
            Ok(value) => value.to_string(),
            Err(_) => text.clone(),
        },
        _ => "(none)".into(),
    }
}

fn field_matches(entry: &Json, key: &str, selector: &str, exact: bool) -> bool {
    match entry.get(key) {
        Ok(Str(text)) => {
            if exact {
                text.eq_ignore_ascii_case(selector)
            } else {
                text.to_lowercase().contains(&selector.to_lowercase())
            }
        }
        _ => false,
    }
}

const DETAIL_KEYS: [&str; 10] = [
    "CFBundleIdentifier",
    "CFBundleName",
    "CFBundleExecutable",
    "CFBundleVersion",
    "CFBundleShortVersionString",
    "_PrelinkExecutableLoadAddr",
    "_PrelinkExecutableSize",
    "_PrelinkKmodInfo",
    "OSBundleRequired",
    "_PrelinkExecutableRelativePath",
];

fn detail_line(entry: &Json, key: &str) -> String {
    let value = match entry.get(key) {
        Ok(Str(text)) => text.clone(),
        Ok(Num(text)) if key == "_PrelinkExecutableLoadAddr" => match text.parse::<u128>() {
            Ok(number) => format!("{number:#x}"),
            Err(_) => text.clone(),
        },
        Ok(Num(text)) => text.clone(),
        _ => "(none)".into(),
    };
    format!("    {key}: {value}\n")
}

pub(super) fn report(args: &Json) -> Result<String> {
    let path = path_arg(args)?;
    let max_file_bytes = bounded_u64(args, "max_file_bytes", MAX_INPUT_BYTES, 4096, MAX_FILE_BYTES)?;
    let max_expanded_bytes =
        bounded_u64(args, "max_expanded_bytes", MAX_EXPANDED_DEFAULT, 4096, MAX_FILE_BYTES)?;
    let iv_text = optional_text(args, "iv")?;
    let key_text = optional_text(args, "key")?;
    if iv_text.is_some() != key_text.is_some() {
        return Err("iv and key must be supplied together".into());
    }
    let kext = optional_text(args, "kext")?;
    let output = output_arg(args, false)?;

    let (bytes, len, digest) = super::apple_img4::read_source(&path, max_file_bytes)?;
    note_account(ReadAccount {
        length: len,
        digest: digest.clone(),
        examined: len,
        complete: true,
        limitations: Vec::new(),
    });

    let (iv, key) = match (iv_text, key_text) {
        (Some(iv_text), Some(key_text)) => {
            let iv_bytes = parse_iv_hex(iv_text)?;
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&iv_bytes);
            let key_bytes = parse_key_hex(key_text)?;
            (Some(iv), Some(key_bytes))
        }
        (None, None) => (None, None),
        _ => unreachable!("iv and key validated together above"),
    };

    let prepared = super::apple_img4::prepare_apple_container(
        &bytes,
        iv.as_ref(),
        key.as_deref(),
        max_expanded_bytes,
    )?;
    let mut limitations: Vec<String> = Vec::new();
    for item in &prepared.limitations {
        note_limit(item);
        limitations.push(item.clone());
    }

    let mut out = String::new();
    out.push_str("Apple kernelcache inspection\n");
    out.push_str(&format!("source: {}\n", path.display()));
    out.push_str(&format!("source length: {len} bytes\n"));
    out.push_str(&format!("source sha256: {digest}\n"));
    out.push_str(&format!("container: {}\n", prepared.container));
    out.push_str(&format!(
        "payload type: {}\n",
        if prepared.component_type.is_empty() {
            "(none)"
        } else {
            &prepared.component_type
        }
    ));
    out.push_str(&format!(
        "payload description: {}\n",
        prepared.description.as_deref().unwrap_or("(none)")
    ));
    out.push_str(&format!("keybag entries: {}\n", prepared.keybag_count));
    out.push_str(&format!("encryption state: {}\n", prepared.encryption_state));
    match prepared.encryption_state {
        "encrypted" => {
            out.push_str(
                "  the payload stays encrypted; supply an unwrapped iv and key to decrypt it\n",
            );
        }
        "plaintext" => {}
        _ => out.push_str(
            "  the keybag layout is not recognized, so the payload state is unknown\n",
        ),
    }

    out.push_str("payload preparation:\n");
    out.push_str(&format!("  compression: {}\n", prepared.compression));
    if prepared.expanded {
        out.push_str(&format!(
            "  expansion: expanded {} bytes; Adler-32 {:08x} verified; compressed stream {} bytes\n",
            prepared.expanded_length,
            prepared.adler32.unwrap_or(0),
            prepared.compressed_length
        ));
        if prepared.suffix_bytes > 0 {
            out.push_str(&format!(
                "  padding after the compressed stream: {} bytes\n",
                prepared.suffix_bytes
            ));
        }
    } else if !prepared.payload.is_empty() {
        out.push_str(&format!(
            "  payload: {} bytes as published\n",
            prepared.payload.len()
        ));
    } else {
        out.push_str("  payload: not published\n");
    }

    if prepared.payload.is_empty() {
        out.push_str("kernelcache: not available (the payload stays encrypted)\n");
        note_limit("kernelcache kext table unavailable: the payload stays encrypted");
        limitations.push("kernelcache kext table unavailable: the payload stays encrypted".into());
        if let Some(selector) = kext {
            out.push_str(&format!("  selector: {selector} (not applied)\n"));
            note_limit("the kext selector was not applied: the payload stays encrypted");
            limitations
                .push("the kext selector was not applied: the payload stays encrypted".into());
        }
    } else {
        match parse_macho(&prepared.payload) {
            Err(error) => {
                out.push_str(&format!(
                    "kernelcache: the payload is not a decodable Mach-O: {error}\n"
                ));
                note_limit("no kext table: the payload is not a decodable Mach-O");
                limitations.push("no kext table: the payload is not a decodable Mach-O".into());
            }
            Ok((image, fat_notes)) => {
                for note in &fat_notes {
                    note_limit(note);
                    limitations.push(note.clone());
                }
                report_kernelcache(&mut out, &prepared.payload, &image, &mut limitations, kext)?;
            }
        }
    }

    if let Some(path) = &output {
        if prepared.payload.is_empty() {
            out.push_str("output: not written (no published payload)\n");
            note_limit("output not written: no published payload");
            limitations.push("output not written: no published payload".into());
        } else {
            std::fs::write(path, &prepared.payload)
                .map_err(|error| format!("Cannot write the output file: {error}"))?;
            out.push_str(&format!(
                "output: wrote {} bytes to {}\n",
                prepared.payload.len(),
                path.display()
            ));
        }
    }

    if !limitations.is_empty() {
        out.push_str("limitations:\n");
        for item in &limitations {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    Ok(out)
}

fn parse_iv_hex(text: &str) -> Result<Vec<u8>> {
    let bytes = parse_hex_like(text, 16)?;
    if bytes.len() != 16 {
        return Err(format!(
            "iv must be 16 bytes of hex ({} bytes given)",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn parse_key_hex(text: &str) -> Result<Vec<u8>> {
    let bytes = parse_hex_like(text, MAX_KEY_BYTES)?;
    if !matches!(bytes.len(), 16 | 24 | 32) {
        return Err(format!(
            "key must be 16, 24 or 32 bytes of hex ({} bytes given)",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn parse_hex_like(text: &str, maximum: usize) -> Result<Vec<u8>> {
    if text.len() > maximum * 2 {
        return Err("the supplied hex is longer than the allowance".into());
    }
    let mut out = Vec::new();
    let raw = text.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        if index + 2 > raw.len() {
            return Err("the supplied hex has an odd number of digits".into());
        }
        let high = (raw[index] as char).to_digit(16).ok_or("the supplied hex is not hex")?;
        let low = (raw[index + 1] as char)
            .to_digit(16)
            .ok_or("the supplied hex is not hex")?;
        out.push((high * 16 + low) as u8);
        index += 2;
    }
    Ok(out)
}

fn report_kernelcache(
    out: &mut String,
    payload: &[u8],
    image: &MachoImage,
    limitations: &mut Vec<String>,
    kext: Option<&str>,
) -> Result<()> {
    out.push_str("kernelcache Mach-O:\n");
    out.push_str(&format!(
        "  magic: {} ({})\n",
        macho_magic_name(image.magic),
        if image.is64 { "64-bit" } else { "32-bit" }
    ));
    out.push_str(&format!(
        "  cputype: {:#x} cpusubtype: {:#x}\n",
        image.cputype, image.cpusubtype
    ));
    out.push_str(&format!(
        "  filetype: {}\n",
        macho_filetype_name(image.filetype)
    ));
    out.push_str(&format!(
        "  ncmds: {} sizeofcmds: {} bytes\n",
        image.ncmds, image.sizeofcmds
    ));
    out.push_str(&format!(
        "  load commands walked: {} of {}{}\n",
        image.walked,
        image.ncmds,
        if image.walk_complete { "" } else { " (the walk ended early)" }
    ));
    out.push_str("  segments:\n");
    for segment in &image.segments {
        out.push_str(&format!(
            "    {}: {} sections\n",
            segment.name,
            segment.sections.len()
        ));
        if segment.truncated {
            note_limit(&format!(
                "the section list of segment {} was truncated",
                segment.name
            ));
            limitations.push(format!(
                "the section list of segment {} was truncated",
                segment.name
            ));
        }
    }

    let Some((segment, section)) = find_prelink_section(image) else {
        out.push_str("prelink information: no __info section found\n");
        note_limit(
            "no __info section: the Mach-O carries no prelink information \
             (a non-kernelcache image?)",
        );
        limitations.push(
            "no __info section: the Mach-O carries no prelink information \
             (a non-kernelcache image?)"
                .into(),
        );
        return Ok(());
    };
    out.push_str(&format!(
        "prelink information: segment {} section {} at file offset {} size {} bytes\n",
        segment.name, section.name, section.offset, section.size
    ));

    let start = section.offset as usize;
    let mut end = start.saturating_add(section.size as usize);
    if end > payload.len() {
        note_limit(&format!(
            "the __info section extends past the payload; it was clamped from {} to {} bytes",
            section.size,
            (payload.len().saturating_sub(start)) as u64
        ));
        limitations.push(format!(
            "the __info section extends past the payload; it was clamped from {} to {} bytes",
            section.size,
            (payload.len().saturating_sub(start)) as u64
        ));
        end = payload.len().min(start.saturating_add(section.size as usize));
        if start >= end {
            out.push_str("  the section starts past the payload; nothing was read\n");
            return Ok(());
        }
    }

    let (document, extra_limitations) = match parse_prelink_info(&payload[start..end]) {
        Ok(result) => result,
        Err(error) => {
            out.push_str(&format!("  the property list was not read: {error}\n"));
            note_limit(&format!("the prelink information was not read: {error}"));
            limitations.push(format!("the prelink information was not read: {error}"));
            return Ok(());
        }
    };
    for item in extra_limitations {
        note_limit(&item);
        limitations.push(item);
    }

    let (entries, layout) = match kext_entries(&document.value) {
        Ok(result) => result,
        Err(error) => {
            out.push_str(&format!("  no kext records: {error}\n"));
            note_limit(&format!("no kext records: {error}"));
            limitations.push(format!("no kext records: {error}"));
            return Ok(());
        }
    };
    out.push_str(&format!(
        "  kext records: {} (layout: {layout}; {} IDREF references resolved, {} duplicate keys replaced)\n",
        entries.len(),
        document.resolved,
        document.replaced
    ));

    let shown = entries.len().min(MAX_KEXT_ENTRIES);
    if entries.len() > MAX_KEXT_ENTRIES {
        note_limit(&format!(
            "the kext table was truncated at {MAX_KEXT_ENTRIES} of {} records",
            entries.len()
        ));
        limitations.push(format!(
            "the kext table was truncated at {MAX_KEXT_ENTRIES} of {} records",
            entries.len()
        ));
    }

    let mut selected: Vec<usize> = Vec::new();
    if let Some(selector) = kext {
        for index in 0..shown {
            if field_matches(&entries[index], "CFBundleIdentifier", selector, true)
                || field_matches(&entries[index], "CFBundleName", selector, true)
            {
                selected.push(index);
            }
        }
        if selected.is_empty() {
            for index in 0..shown {
                if field_matches(&entries[index], "CFBundleIdentifier", selector, false)
                    || field_matches(&entries[index], "CFBundleName", selector, false)
                {
                    selected.push(index);
                }
            }
        }
        if selected.is_empty() {
            return Err(format!("no kext matches the selector '{selector}'"));
        }
        out.push_str(&format!(
            "  selector: {selector} matched {} record(s)\n",
            selected.len()
        ));
    }

    let listed: Vec<usize> = if selected.is_empty() {
        (0..shown).collect()
    } else {
        selected.clone()
    };
    out.push_str("kexts:\n");
    for index in &listed {
        out.push_str(&format!(
            "  [{index}] {} | {} | {} | load {} | size {}\n",
            field_text(&entries[*index], "CFBundleIdentifier"),
            field_text(&entries[*index], "CFBundleName"),
            field_text(&entries[*index], "CFBundleVersion"),
            field_number(&entries[*index], "_PrelinkExecutableLoadAddr", true),
            field_number(&entries[*index], "_PrelinkExecutableSize", false),
        ));
    }
    if !selected.is_empty() {
        out.push_str("selected record detail:\n");
        for index in &selected {
            out.push_str(&format!("  [{index}]\n"));
            for key in DETAIL_KEYS {
                out.push_str(&detail_line(&entries[*index], key));
            }
        }
    }
    Ok(())
}