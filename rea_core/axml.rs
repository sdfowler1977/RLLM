//! Android binary XML and a small manifest XML tree.
//! `line`, `column`, and `offset` are source positions and stay put when `refresh_text` rewrites `Document::text`.
//! Text XML offsets are UTF-16 code units in the original text. Text lines count CR, LF, and CRLF.
//! Binary XML offsets are byte offsets of the element chunk, and `line` is that chunk's line number.
//! Binary XML `column` is 0 because the chunk has no column.
//! Stored text and attribute values normalize a carriage return, and a carriage return followed by a line feed, to one line feed.
//! An undeclared attribute then stores the remaining syntax space as a space. Character references stay as written.
use crate::Json;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

pub const TOOLS: &[&str] = &[];

pub fn call(tool: &str, _args: &Json) -> Result<Json, String> {
    Err(format!(
        "{tool} is not an Android binary XML operation; package inspection is registered separately"
    ))
}

const XML: u16 = 0x0003;
pub const STRING_POOL_TYPE: u16 = 0x0001;
const STRING_POOL: u16 = STRING_POOL_TYPE;
const START_NS: u16 = 0x0100;
const END_NS: u16 = 0x0101;
const START_EL: u16 = 0x0102;
const END_EL: u16 = 0x0103;
const CDATA: u16 = 0x0104;
const UTF8: u32 = 1 << 8;
pub const ANDROID_URI: &str = "http://schemas.android.com/apk/res/android";
const XML_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_URI: &str = "http://www.w3.org/2000/xmlns/";
const MAX_XML_DEPTH: usize = 65_536;
const MAX_POOL_TEXT: usize = 256 * 1024 * 1024;
/// Copies of pool strings into the tree, and the rendered document, each stay
/// under this cap. The pool limit does not cover those copies. 4 MiB is above
/// a deep tree of 20000 elements and below the amplification that turns a
/// few dozen kilobytes of input into tens of megabytes of output.
const MAX_DOCUMENT_TEXT: usize = 4 * 1024 * 1024;
const XML_DEADLINE: Duration = Duration::from_secs(30);
const STYLE_DEADLINE: Duration = Duration::from_secs(8);

thread_local! {
    static XML_DEADLINE_AT: Cell<Option<Instant>> = const { Cell::new(None) };
    static XML_DEADLINE_TICKS: Cell<u32> = const { Cell::new(0) };
}

struct DeadlineScope {
    previous: Option<Instant>,
}

impl DeadlineScope {
    fn enter(budget: Duration) -> Self {
        let previous = XML_DEADLINE_AT.with(|slot| {
            let previous = slot.get();
            if previous.is_none() {
                slot.set(Some(Instant::now() + budget));
            }
            previous
        });
        Self { previous }
    }
}

impl Drop for DeadlineScope {
    fn drop(&mut self) {
        XML_DEADLINE_AT.with(|slot| slot.set(self.previous));
    }
}

fn charge_deadline() -> Result<(), String> {
    let tick = XML_DEADLINE_TICKS.with(|ticks| {
        let next = ticks.get().wrapping_add(1);
        ticks.set(next);
        next
    });
    if tick & 63 != 0 {
        return Ok(());
    }
    let expired = XML_DEADLINE_AT.with(|slot| slot.get().is_some_and(|deadline| Instant::now() >= deadline));
    if expired {
        Err("XML parsing exceeded its time budget".into())
    } else {
        Ok(())
    }
}

struct TextBudget {
    copies: usize,
}

impl TextBudget {
    fn new() -> Self {
        Self { copies: 0 }
    }

    fn copy(&mut self, bytes: usize) -> Result<(), String> {
        self.copies = self.copies.checked_add(bytes).ok_or("XML text budget overflows")?;
        if self.copies > MAX_DOCUMENT_TEXT {
            return Err("XML attribute values and text exceed the document budget".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct Document {
    pub text: String,
    pub root: Element,
    pub doctype: bool,
}

#[derive(Clone, Debug)]
pub struct Element {
    pub name: String,
    pub prefix: Option<String>,
    pub ns: Option<String>,
    pub attrs: Vec<Attribute>,
    pub children: Vec<Child>,
    pub line: u32,
    pub column: u32,
    pub offset: u32,
}

#[derive(Clone, Debug)]
pub struct Attribute {
    pub prefix: Option<String>,
    pub name: String,
    pub value: String,
    pub ns: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Child {
    Element(Element),
    Text(String),
}

impl Element {
    pub fn android_attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|attr| attr.name == name && attr.ns.as_deref() == Some(ANDROID_URI))
            .map(|attr| attr.value.as_str())
    }

    pub fn plain_attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|attr| attr.name == name && attr.prefix.is_none())
            .map(|attr| attr.value.as_str())
    }

    pub fn elements(&self) -> Vec<&Element> {
        self.children
            .iter()
            .filter_map(|child| match child {
                Child::Element(element) => Some(element),
                Child::Text(_) => None,
            })
            .collect()
    }
}

impl Drop for Element {
    fn drop(&mut self) {
        let mut pending = std::mem::take(&mut self.children);
        while let Some(child) = pending.pop() {
            if let Child::Element(mut element) = child {
                pending.append(&mut element.children);
            }
        }
    }
}

pub fn read_pool(file: &[u8], start: usize) -> Result<(Vec<String>, usize), String> {
    let _deadline = DeadlineScope::enter(XML_DEADLINE);
    if start.checked_add(28).ok_or("string pool header overflows")? > file.len() {
        return Err("string pool header is truncated".into());
    }
    let kind = u16_at(file, start)?;
    if kind != STRING_POOL {
        return Err(format!("expected a string pool chunk, found type 0x{kind:04x}"));
    }
    let header = u16_at(file, field_at(start, 2)?)? as usize;
    let size = u32_at(file, field_at(start, 4)?)? as usize;
    let end = start.checked_add(size).ok_or("string pool size overflows")?;
    if header < 28 || size < header || end > file.len() {
        return Err("string pool chunk is truncated or shorter than its header".into());
    }
    let count = u32_at(file, field_at(start, 8)?)? as usize;
    let style_count = u32_at(file, field_at(start, 12)?)? as usize;
    let flags = u32_at(file, field_at(start, 16)?)?;
    let strings_at = u32_at(file, field_at(start, 20)?)? as usize;
    let styles_at = u32_at(file, field_at(start, 24)?)? as usize;
    if count > 1_000_000 {
        return Err("string pool exceeds 1000000 strings".into());
    }
    if style_count > 1_000_000 {
        return Err("string pool exceeds 1000000 styles".into());
    }
    let table = start.checked_add(header).ok_or("string pool table overflows")?;
    let string_bytes = count.checked_mul(4).ok_or("string pool offset table overflows")?;
    let style_bytes = style_count.checked_mul(4).ok_or("string pool style offset table overflows")?;
    let table_bytes = string_bytes.checked_add(style_bytes).ok_or("string pool offset table overflows")?;
    let tables_end = header.checked_add(table_bytes).ok_or("string pool offset table overflows")?;
    if table.checked_add(table_bytes).ok_or("string pool offset table overflows")? > end {
        return Err("string pool offset table is outside the chunk".into());
    }
    let base = start.checked_add(strings_at).ok_or("string data offset overflows")?;
    if count > 0 && strings_at < tables_end {
        return Err("string data overlaps the string pool offset table".into());
    }
    if count > 0 && base > end {
        return Err("string data offset is outside the pool chunk".into());
    }
    let string_end = string_data_end(start, end, strings_at, styles_at, style_count, tables_end)?;
    if style_count > 0 {
        let style_table = table.checked_add(string_bytes).ok_or("string pool style offset table overflows")?;
        validate_styles(file, style_table, style_count, string_end, end, count)?;
    }
    let utf8 = flags & UTF8 != 0;
    let span = if base <= string_end { string_end - base } else { 0 };
    let limit = span.saturating_mul(2).min(MAX_POOL_TEXT);
    let mut strings: Vec<String> = Vec::new();
    let mut shared: BTreeMap<usize, usize> = BTreeMap::new();
    let mut total = 0usize;
    for index in 0..count {
        charge_deadline()?;
        let slot = table.checked_add(index.checked_mul(4).ok_or("string pool offset table overflows")?).ok_or("string pool offset table overflows")?;
        let rel = u32_at(file, slot)? as usize;
        if let Some(first) = shared.get(&rel).copied() {
            let text = strings[first].clone();
            total = total.checked_add(text.len()).ok_or("string pool decoded bytes overflow")?;
            if total > limit {
                return Err("string pool decoded text exceeds the bytes stored in the chunk".into());
            }
            strings.push(text);
            continue;
        }
        let at = base.checked_add(rel).ok_or("string offset overflows")?;
        if at >= string_end {
            return Err(format!("string {index} offset is outside the pool string data"));
        }
        let text = if utf8 { read_utf8(file, at, string_end)? } else { read_utf16(file, at, string_end)? };
        total = total.checked_add(text.len()).ok_or("string pool decoded bytes overflow")?;
        if total > limit {
            return Err("string pool decoded text exceeds the bytes stored in the chunk".into());
        }
        shared.insert(rel, strings.len());
        strings.push(text);
    }
    Ok((strings, end))
}

fn string_data_end(start: usize, chunk_end: usize, strings_at: usize, styles_at: usize, style_count: usize, tables_end: usize) -> Result<usize, String> {
    if styles_at == 0 {
        if style_count > 0 {
            return Err("style data offset is missing".into());
        }
        return Ok(chunk_end);
    }
    if styles_at < tables_end {
        return Err("style data overlaps the string pool offset table".into());
    }
    let styles_abs = start.checked_add(styles_at).ok_or("style data offset overflows")?;
    if styles_abs > chunk_end || styles_at < strings_at {
        return Err("style data offset is outside the string pool".into());
    }
    if style_count > 0 && styles_at <= strings_at {
        return Err("style data starts inside the string data".into());
    }
    Ok(styles_abs)
}

fn style_bit(seen: &[u8], index: usize) -> bool {
    seen.get(index / 8).is_some_and(|byte| byte & (1u8 << (index % 8)) != 0)
}

fn set_style_bit(seen: &mut [u8], index: usize) {
    if let Some(byte) = seen.get_mut(index / 8) {
        *byte |= 1u8 << (index % 8);
    }
}

fn validate_styles(file: &[u8], style_table: usize, style_count: usize, styles_abs: usize, chunk_end: usize, string_count: usize) -> Result<(), String> {
    if styles_abs > chunk_end {
        return Err("style data offset is outside the string pool".into());
    }
    let region_len = chunk_end - styles_abs;
    // Every cursor in the style bytes is examined at most once, so shared and
    // overlapping offsets cannot repeat a walk. The step cap is that byte count.
    let step_limit = region_len.saturating_add(1);
    let seen_len = region_len / 8 + 1;
    let mut seen = vec![0u8; seen_len];
    let mut steps = 0usize;
    let style_deadline = Instant::now() + STYLE_DEADLINE;
    for index in 0..style_count {
        charge_deadline()?;
        if index & 63 == 0 && Instant::now() >= style_deadline {
            return Err("style span parsing exceeded its time budget".into());
        }
        let slot = style_table
            .checked_add(index.checked_mul(4).ok_or("style offset overflows")?)
            .ok_or("style offset overflows")?;
        let rel = u32_at(file, slot)?;
        if rel == 0xffff_ffff {
            continue;
        }
        let rel = rel as usize;
        if rel > region_len {
            return Err("style offset is outside the style data".into());
        }
        if rel < region_len && style_bit(&seen, rel) {
            continue;
        }
        let mut cursor = styles_abs.checked_add(rel).ok_or("style offset overflows")?;
        let mut fresh = Vec::new();
        loop {
            let at = cursor.checked_sub(styles_abs).ok_or("style offset overflows")?;
            if at >= region_len {
                return Err("style span is truncated".into());
            }
            if style_bit(&seen, at) {
                break;
            }
            steps = steps.checked_add(1).ok_or("style span is truncated")?;
            if steps > step_limit {
                return Err("style span work exceeds the style data".into());
            }
            if steps & 63 == 0 {
                charge_deadline()?;
                if Instant::now() >= style_deadline {
                    return Err("style span parsing exceeded its time budget".into());
                }
            }
            let name_end = cursor.checked_add(4).ok_or("style span is truncated")?;
            if name_end > chunk_end {
                return Err("style span is truncated".into());
            }
            let name = u32_at(file, cursor)?;
            fresh.push(at);
            if name == 0xffff_ffff {
                break;
            }
            let span_end = cursor.checked_add(12).ok_or("style span is truncated")?;
            if span_end > chunk_end {
                return Err("style span is truncated".into());
            }
            if name as usize >= string_count {
                return Err("style span name is outside the string pool".into());
            }
            cursor = span_end;
        }
        for at in fresh {
            set_style_bit(&mut seen, at);
        }
    }
    Ok(())
}

pub fn decode(file: &[u8]) -> Result<Document, String> {
    let _deadline = DeadlineScope::enter(XML_DEADLINE);
    if file.len() < 8 {
        return Err("binary XML header is truncated".into());
    }
    let kind = u16_at(file, 0)?;
    if kind != XML {
        return Err(format!("binary XML magic 0x{kind:04x} is not a resource XML document"));
    }
    let header = u16_at(file, 2)? as usize;
    let size = u32_at(file, 4)? as usize;
    if header < 8 || size < header || size > file.len() {
        return Err("binary XML size does not cover the header or exceeds the buffer".into());
    }
    let mut at = header;
    let mut pool: Vec<String> = Vec::new();
    let mut have_pool = false;
    let mut prefixes: Vec<(String, String)> = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut budget = TextBudget::new();
    while at.checked_add(8).is_some_and(|end| end <= size) {
        charge_deadline()?;
        let chunk = u16_at(file, at)?;
        let header_size = u16_at(file, field_at(at, 2)?)? as usize;
        let chunk_size = u32_at(file, field_at(at, 4)?)? as usize;
        let next = at.checked_add(chunk_size).ok_or("binary XML chunk size overflows")?;
        if chunk_size < 8 || header_size > chunk_size || next > size {
            return Err(format!("binary XML chunk at {at} is truncated or inconsistent"));
        }
        if header_size < 8 {
            return Err("binary XML chunk header is shorter than 8 bytes".into());
        }
        if matches!(chunk, START_NS | END_NS | START_EL | END_EL | CDATA) && header_size < 16 {
            return Err("binary XML node header is shorter than 16 bytes".into());
        }
        match chunk {
            STRING_POOL if !have_pool => {
                let (strings, end) = read_pool(file, at)?;
                if end != next {
                    return Err("string pool chunk size disagrees with its header".into());
                }
                pool = strings;
                have_pool = true;
            }
            START_NS => {
                if prefixes.len() >= MAX_XML_DEPTH {
                    return Err("binary XML namespace nesting exceeds 65536".into());
                }
                let (prefix, uri) = namespace_pair(file, at, header_size, &pool)?;
                validate_namespace_name(&prefix, &uri)?;
                budget.copy(prefix.len())?;
                budget.copy(uri.len())?;
                prefixes.push((prefix, uri));
            }
            END_NS => {
                let (prefix, uri) = namespace_pair(file, at, header_size, &pool)?;
                match prefixes.last() {
                    Some((open_prefix, open_uri)) if open_prefix == &prefix && open_uri == &uri => {
                        prefixes.pop();
                    }
                    Some((open_prefix, open_uri)) => {
                        return Err(format!(
                            "binary XML namespace end {prefix}:{uri} does not match open {open_prefix}:{open_uri}"
                        ));
                    }
                    None => return Err("binary XML namespace end has no matching start".into()),
                }
            }
            START_EL => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err("binary XML element nesting exceeds 65536".into());
                }
                let line_number = if header_size >= 12 { u32_at(file, field_at(at, 8)?)? } else { 1 };
                let element = start_element(file, at, header_size, chunk_size, &pool, &prefixes, line_number, at, &mut budget)?;
                stack.push(element);
            }
            END_EL => {
                // The end-element extension stores the namespace URI, then the local name.
                let (uri, name) = namespace_pair(file, at, header_size, &pool)?;
                require_ncname(&name, "element name")?;
                let element = stack.pop().ok_or("binary XML element end has no matching start")?;
                let prefix = prefix_for(&prefixes, &uri);
                if element.name != name || element.prefix != prefix {
                    return Err(format!(
                        "binary XML element end {name} does not match open {}",
                        element.name
                    ));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(Child::Element(element));
                } else if root.is_some() {
                    return Err("binary XML has more than one root element".into());
                } else {
                    root = Some(element);
                }
            }
            CDATA => {
                let text = cdata_text(file, at, header_size, &pool, &mut budget)?;
                let parent = stack.last_mut().ok_or("binary XML text is outside an element")?;
                parent.children.push(Child::Text(text));
            }
            _ => {}
        }
        at = next;
    }
    if at != size {
        return Err("binary XML chunks do not consume the declared file size".into());
    }
    if !stack.is_empty() {
        return Err("binary XML ended inside an open element".into());
    }
    if !prefixes.is_empty() {
        return Err("binary XML ended inside an open namespace".into());
    }
    let mut root = root.ok_or("binary XML contains no root element")?;
    let mut text = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    render(&mut root, &mut text)?;
    reserve_render(&text, 1)?;
    text.push('\n');
    Ok(Document { text, root, doctype: false })
}

pub fn refresh_text(document: &mut Document) -> Result<(), String> {
    let _deadline = DeadlineScope::enter(XML_DEADLINE);
    let mut text = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    render(&mut document.root, &mut text)?;
    document.text = text;
    Ok(())
}

struct OpenElement {
    element: Element,
    ns_base: usize,
}

struct Binding {
    prefix: String,
    uri: String,
}

fn lookup_binding(prefix: &str, local: &[Binding], inherited: &[Binding]) -> Result<Option<String>, String> {
    if prefix == "xml" {
        return Ok(Some("http://www.w3.org/XML/1998/namespace".into()));
    }
    if prefix == "xmlns" {
        return Err("XML prefix xmlns is reserved".into());
    }
    for scope in [local, inherited] {
        if let Some(found) = scope.iter().rev().find(|binding| binding.prefix == prefix) {
            return Ok(Some(found.uri.clone()));
        }
    }
    Err(format!("XML prefix {prefix} is not declared"))
}

fn default_binding(local: &[Binding], inherited: &[Binding]) -> Option<String> {
    for scope in [local, inherited] {
        if let Some(found) = scope.iter().rev().find(|binding| binding.prefix.is_empty()) {
            if found.uri.is_empty() {
                return None;
            }
            return Some(found.uri.clone());
        }
    }
    None
}

pub fn parse_text(text: &str) -> Result<Document, String> {
    if text.len() > MAX_DOCUMENT_TEXT {
        return Err("XML source exceeds the document budget".into());
    }
    let _deadline = DeadlineScope::enter(XML_DEADLINE);
    let mut cursor = Cursor { text, index: 0, line: 1, column: 1, offset: 0, consumed_empty: false, after_cr: false, copies: 0 };
    let mut doctype = false;
    let mut root: Option<Element> = None;
    let mut stack: Vec<OpenElement> = Vec::new();
    let mut bindings: Vec<Binding> = Vec::new();
    skip_bom(&mut cursor)?;
    while cursor.index < cursor.text.len() {
        charge_deadline()?;
        if stack.is_empty() {
            cursor.skip_space()?;
        }
        if cursor.index >= cursor.text.len() {
            break;
        }
        if cursor.starts_with("<?") {
            cursor.skip_until("?>")?;
            continue;
        }
        if cursor.starts_with("<!--") {
            cursor.comment()?;
            continue;
        }
        if cursor.starts_doctype() {
            doctype = true;
            cursor.skip_declaration()?;
            continue;
        }
        if cursor.starts_with("<![CDATA[") {
            let value = cursor.cdata()?;
            let parent = stack.last_mut().ok_or("XML text is outside an element")?;
            parent.element.children.push(Child::Text(value));
            continue;
        }
        if cursor.starts_with("</") {
            let (prefix, name) = cursor.end_tag()?;
            let open = stack.pop().ok_or("XML end tag has no matching start")?;
            bindings.truncate(open.ns_base);
            if open.element.name != name || open.element.prefix != prefix {
                return Err(format!("XML end tag {name} does not match open {}", open.element.name));
            }
            if let Some(parent) = stack.last_mut() {
                parent.element.children.push(Child::Element(open.element));
            } else if root.is_some() {
                return Err("XML has more than one root element".into());
            } else {
                root = Some(open.element);
            }
            continue;
        }
        if cursor.starts_with("<") {
            if stack.len() >= MAX_XML_DEPTH {
                return Err("XML element nesting exceeds 65536".into());
            }
            let ns_base = bindings.len();
            let (element, introduced) = cursor.start_tag(&bindings)?;
            bindings.extend(introduced);
            if element.children.is_empty() && cursor.consumed_empty {
                bindings.truncate(ns_base);
                if let Some(parent) = stack.last_mut() {
                    parent.element.children.push(Child::Element(element));
                } else if root.is_some() {
                    return Err("XML has more than one root element".into());
                } else {
                    root = Some(element);
                }
            } else {
                stack.push(OpenElement { element, ns_base });
            }
            continue;
        }
        let value = cursor.text_node()?;
        if value.is_empty() {
            return Err("XML text is empty".into());
        }
        let parent = stack.last_mut().ok_or("XML text is outside an element")?;
        parent.element.children.push(Child::Text(value));
    }
    if !stack.is_empty() {
        return Err("XML ended inside an open element".into());
    }
    let root = root.ok_or("XML contains no root element")?;
    Ok(Document { text: text.to_string(), root, doctype })
}

struct RenderFrame {
    element: Element,
    depth: usize,
    slot: usize,
    next_child: usize,
    phase: u8,
    tag: String,
    declared: usize,
    self_close: bool,
    inline: bool,
}

fn blank_element() -> Element {
    Element {
        name: String::new(),
        prefix: None,
        ns: None,
        attrs: Vec::new(),
        children: Vec::new(),
        line: 1,
        column: 1,
        offset: 0,
    }
}

fn has_text(children: &[Child]) -> bool {
    children.iter().any(|child| matches!(child, Child::Text(_)))
}

fn render(root: &mut Element, out: &mut String) -> Result<(), String> {
    let mut taken = blank_element();
    std::mem::swap(root, &mut taken);
    let inline = has_text(&taken.children);
    let mut stack = vec![RenderFrame {
        element: taken,
        depth: 0,
        slot: 0,
        next_child: 0,
        phase: 0,
        tag: String::new(),
        declared: 0,
        self_close: false,
        inline,
    }];
    let mut open_ns: Vec<(String, String)> = Vec::new();
    let result = render_frames(&mut stack, &mut open_ns, out);
    if let Err(error) = result {
        restore_frames(&mut stack);
        if let Some(frame) = stack.pop() {
            *root = frame.element;
        }
        return Err(error);
    }
    if let Some(frame) = stack.pop() {
        *root = frame.element;
    }
    Ok(())
}

fn restore_frames(stack: &mut Vec<RenderFrame>) {
    while stack.len() > 1 {
        let done = stack.pop().unwrap();
        let parent = stack.last_mut().unwrap();
        if let Some(Child::Element(slot)) = parent.element.children.get_mut(done.slot) {
            *slot = done.element;
        }
    }
}

fn render_frames(stack: &mut Vec<RenderFrame>, open_ns: &mut Vec<(String, String)>, out: &mut String) -> Result<(), String> {
    let _deadline = DeadlineScope::enter(XML_DEADLINE);
    loop {
        charge_deadline()?;
        let len = stack.len();
        if len == 0 {
            return Ok(());
        }
        let phase = stack[len - 1].phase;
        if phase == 0 {
            let existing = declarations_on_element(&stack[len - 1].element);
            let extra = needed_declarations(&stack[len - 1].element, open_ns);
            let depth = stack[len - 1].depth;
            let tag_name = tag(&stack[len - 1].element);
            let parent_inline = len > 1 && stack[len - 2].inline;
            stack[len - 1].tag = tag_name.clone();
            stack[len - 1].self_close = stack[len - 1].element.children.is_empty();
            if !parent_inline {
                push_indent(out, depth)?;
            }
            append_raw(out, "<")?;
            append_raw(out, &tag_name)?;
            for (prefix, uri) in &extra {
                if prefix.is_empty() {
                    append_raw(out, " xmlns=\"")?;
                } else {
                    append_raw(out, " xmlns:")?;
                    append_raw(out, prefix)?;
                    append_raw(out, "=\"")?;
                }
                append_escaped(out, uri)?;
                append_raw(out, "\"")?;
            }
            for attr in &stack[len - 1].element.attrs {
                let name = attribute_name(attr);
                append_raw(out, " ")?;
                append_raw(out, &name)?;
                append_raw(out, "=\"")?;
                append_escaped(out, &attr.value)?;
                append_raw(out, "\"")?;
            }
            if stack[len - 1].self_close {
                append_raw(out, if parent_inline { " />" } else { " />\n" })?;
                stack[len - 1].phase = 2;
            } else if stack[len - 1].inline {
                append_raw(out, ">")?;
                stack[len - 1].phase = 1;
            } else {
                append_raw(out, ">\n")?;
                stack[len - 1].phase = 1;
            }
            stack[len - 1].declared = existing.len() + extra.len();
            open_ns.extend(existing);
            open_ns.extend(extra);
            continue;
        }
        if phase == 1 {
            let next = stack[len - 1].next_child;
            let child_count = stack[len - 1].element.children.len();
            if next < child_count {
                if matches!(stack[len - 1].element.children[next], Child::Element(_)) {
                    let mut child = blank_element();
                    if let Child::Element(slot) = &mut stack[len - 1].element.children[next] {
                        std::mem::swap(slot, &mut child);
                    }
                    let depth = stack[len - 1].depth + 1;
                    if depth > MAX_XML_DEPTH {
                        if let Child::Element(slot) = &mut stack[len - 1].element.children[next] {
                            *slot = child;
                        }
                        return Err("XML element nesting exceeds 65536".into());
                    }
                    let child_inline = stack[len - 1].inline || has_text(&child.children);
                    stack[len - 1].next_child = next + 1;
                    stack.push(RenderFrame {
                        element: child,
                        depth,
                        slot: next,
                        next_child: 0,
                        phase: 0,
                        tag: String::new(),
                        declared: 0,
                        self_close: false,
                        inline: child_inline,
                    });
                    continue;
                }
                if let Child::Text(text) = &stack[len - 1].element.children[next] {
                    append_escaped(out, text)?;
                }
                stack[len - 1].next_child = next + 1;
                continue;
            }
            let depth = stack[len - 1].depth;
            let tag_name = stack[len - 1].tag.clone();
            let parent_inline = len > 1 && stack[len - 2].inline;
            if !stack[len - 1].inline {
                push_indent(out, depth)?;
            }
            append_raw(out, "</")?;
            append_raw(out, &tag_name)?;
            append_raw(out, ">")?;
            if !parent_inline {
                append_raw(out, "\n")?;
            }
            stack[len - 1].phase = 2;
            continue;
        }
        let declared = stack[len - 1].declared;
        open_ns.truncate(open_ns.len().saturating_sub(declared));
        if stack.len() == 1 {
            return Ok(());
        }
        let done = stack.pop().unwrap();
        if let Some(Child::Element(slot)) = stack.last_mut().unwrap().element.children.get_mut(done.slot) {
            *slot = done.element;
        }
    }
}

fn declarations_on_element(element: &Element) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for attr in &element.attrs {
        if attr.prefix.as_deref() == Some("xmlns") {
            found.push((attr.name.clone(), attr.value.clone()));
        } else if attr.prefix.is_none() && attr.name == "xmlns" {
            found.push((String::new(), attr.value.clone()));
        }
    }
    found
}

fn has_xmlns(element: &Element, prefix: &str) -> bool {
    if prefix.is_empty() {
        element.attrs.iter().any(|attr| attr.prefix.is_none() && attr.name == "xmlns")
    } else {
        element.attrs.iter().any(|attr| attr.prefix.as_deref() == Some("xmlns") && attr.name == prefix)
    }
}

fn needed_declarations(element: &Element, open_ns: &[(String, String)]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut consider = |prefix: &str, uri: &str| {
        if has_xmlns(element, prefix) || found.iter().any(|(existing, _)| existing == prefix) {
            return;
        }
        if open_ns.iter().rev().find(|(existing, _)| existing == prefix).is_some_and(|(_, bound)| bound == uri) {
            return;
        }
        found.push((prefix.to_string(), uri.to_string()));
    };
    if let Some(uri) = &element.ns {
        consider(element.prefix.as_deref().unwrap_or(""), uri);
    }
    for attr in &element.attrs {
        if let Some(prefix) = declared_attribute_prefix(attr) {
            if let Some(uri) = attr.ns.as_deref() {
                consider(&prefix, uri);
            }
        }
    }
    found
}

fn declared_attribute_prefix(attr: &Attribute) -> Option<String> {
    if attr.prefix.as_deref() == Some("xmlns") || (attr.prefix.is_none() && attr.name == "xmlns") {
        return None;
    }
    let uri = attr.ns.as_deref().filter(|uri| !uri.is_empty())?;
    if uri == XMLNS_URI {
        return None;
    }
    if let Some(prefix) = attr.prefix.as_deref().filter(|prefix| !prefix.is_empty()) {
        return Some(prefix.to_string());
    }
    // The default namespace does not apply to attributes. An empty prefix would
    // be written as an un-namespaced name and would not parse back.
    Some(if uri == ANDROID_URI { "android".to_string() } else { "ns".to_string() })
}

fn attribute_name(attr: &Attribute) -> String {
    if let Some(prefix) = declared_attribute_prefix(attr) {
        return format!("{prefix}:{}", attr.name);
    }
    if let Some(prefix) = attr.prefix.as_deref().filter(|prefix| !prefix.is_empty()) {
        return format!("{prefix}:{}", attr.name);
    }
    attr.name.clone()
}

fn push_indent(out: &mut String, depth: usize) -> Result<(), String> {
    let levels = depth.min(32);
    let width = levels.checked_mul(2).ok_or("XML rendered text budget overflows")?;
    reserve_render(out, width)?;
    for _ in 0..levels {
        out.push_str("  ");
    }
    Ok(())
}

fn tag(element: &Element) -> String {
    match &element.prefix {
        Some(prefix) if !prefix.is_empty() => format!("{prefix}:{}", element.name),
        _ => element.name.clone(),
    }
}

fn start_element(
    file: &[u8],
    at: usize,
    header_size: usize,
    chunk_size: usize,
    pool: &[String],
    prefixes: &[(String, String)],
    line: u32,
    offset: usize,
    budget: &mut TextBudget,
) -> Result<Element, String> {
    let attribute_header = header_size.checked_add(20).ok_or("binary XML start element is shorter than its attribute header")?;
    if header_size < 16 || attribute_header > chunk_size {
        return Err("binary XML start element is shorter than its attribute header".into());
    }
    let ext = at.checked_add(header_size).ok_or("binary XML start element header overflows")?;
    let ns = string_or_empty(pool, i32_at(file, ext)?)?;
    require_xml_chars(&ns, "element namespace")?;
    if ns == XMLNS_URI {
        return Err("XML namespace xmlns cannot be an element namespace".into());
    }
    budget.copy(ns.len())?;
    let name = string_required(pool, i32_at(file, field_at(ext, 4)?)?, "element name")?;
    require_ncname(&name, "element name")?;
    budget.copy(name.len())?;
    let attribute_start = u16_at(file, field_at(ext, 8)?)? as usize;
    let attribute_size = u16_at(file, field_at(ext, 10)?)? as usize;
    let attribute_count = u16_at(file, field_at(ext, 12)?)? as usize;
    if attribute_start < 20 {
        return Err("binary XML attribute start is inside the element header".into());
    }
    if attribute_size < 20 {
        return Err("binary XML attribute size is below 20 bytes".into());
    }
    if attribute_count > 4096 {
        return Err("binary XML element exceeds 4096 attributes".into());
    }
    let base = ext.checked_add(attribute_start).ok_or("attribute offset overflows")?;
    let bytes = attribute_count.checked_mul(attribute_size).ok_or("attribute table overflows")?;
    let chunk_end = at.checked_add(chunk_size).ok_or("binary XML element chunk overflows")?;
    if base.checked_add(bytes).ok_or("attribute table overflows")? > chunk_end {
        return Err("binary XML attributes extend outside the element chunk".into());
    }
    let mut attrs = Vec::with_capacity(attribute_count);
    let mut seen = BTreeSet::new();
    for index in 0..attribute_count {
        let step = index.checked_mul(attribute_size).ok_or("attribute offset overflows")?;
        let pos = base.checked_add(step).ok_or("attribute offset overflows")?;
        let uri = string_or_empty(pool, i32_at(file, pos)?)?;
        require_xml_chars(&uri, "attribute namespace")?;
        if uri == XMLNS_URI {
            return Err("XML namespace xmlns cannot be an attribute namespace".into());
        }
        budget.copy(uri.len())?;
        let name = string_required(pool, i32_at(file, field_at(pos, 4)?)?, "attribute name")?;
        require_ncname(&name, "attribute name")?;
        budget.copy(name.len())?;
        let raw = i32_at(file, field_at(pos, 8)?)?;
        let value_size = u16_at(file, field_at(pos, 12)?)?;
        if value_size < 8 {
            return Err("binary XML attribute value is shorter than 8 bytes".into());
        }
        let type_at = field_at(pos, 15)?;
        let data_type = *file.get(type_at).ok_or("binary XML attribute value is truncated")?;
        let data = u32_at(file, field_at(pos, 16)?)?;
        let value = if raw >= 0 && data_type == 0x03 {
            string_required(pool, raw, "attribute raw value")?
        } else {
            typed_value(pool, &name, data_type, data)?
        };
        require_xml_chars(&value, "attribute value")?;
        budget.copy(value.len())?;
        let prefix = prefix_for_attribute(prefixes, &uri)?;
        if let Some(text) = &prefix {
            budget.copy(text.len())?;
        }
        let ns = if uri.is_empty() { None } else { Some(uri) };
        let key = (ns.clone().unwrap_or_default(), name.clone());
        if !seen.insert(key) {
            return Err(format!("binary XML attribute {name} is duplicated"));
        }
        attrs.push(Attribute { prefix, name, value, ns });
    }
    let prefix = prefix_for(prefixes, &ns);
    if let Some(text) = &prefix {
        if !text.is_empty() {
            require_ncname(text, "element prefix")?;
        }
        budget.copy(text.len())?;
    }
    let element_ns = if ns.is_empty() { None } else { Some(ns.clone()) };
    Ok(Element {
        name,
        prefix,
        ns: element_ns,
        attrs,
        children: Vec::new(),
        line,
        column: 0,
        offset: u32::try_from(offset).map_err(|_| "binary XML element offset exceeds 32 bits".to_string())?,
    })
}

fn prefix_for(prefixes: &[(String, String)], uri: &str) -> Option<String> {
    if uri.is_empty() {
        return None;
    }
    if uri == XML_URI {
        return Some("xml".into());
    }
    if uri == XMLNS_URI {
        return None;
    }
    prefixes
        .iter()
        .rev()
        .find(|(_, bound)| bound == uri)
        .map(|(prefix, _)| prefix.clone())
        .or_else(|| if uri == ANDROID_URI { Some("android".into()) } else { Some("ns".into()) })
}

fn prefix_for_attribute(prefixes: &[(String, String)], uri: &str) -> Result<Option<String>, String> {
    if uri.is_empty() {
        return Ok(None);
    }
    if uri == XMLNS_URI {
        return Err("XML namespace xmlns cannot be an attribute namespace".into());
    }
    if uri == XML_URI {
        return Ok(Some("xml".into()));
    }
    // Attributes do not inherit the default namespace. The most recent binding
    // may be the empty prefix; keep walking until a named prefix is current.
    let mut seen = BTreeSet::new();
    for (prefix, bound) in prefixes.iter().rev() {
        charge_deadline()?;
        if !seen.insert(prefix.as_str()) {
            continue;
        }
        if prefix.is_empty() || prefix == "xmlns" || prefix == "xml" {
            continue;
        }
        if bound == uri {
            return Ok(Some(prefix.clone()));
        }
    }
    Ok(Some(available_prefix(prefixes, uri)?))
}

fn prefix_binding<'a>(prefixes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    prefixes.iter().rev().find(|(prefix, _)| prefix == name).map(|(_, bound)| bound.as_str())
}

fn available_prefix(prefixes: &[(String, String)], uri: &str) -> Result<String, String> {
    if uri == XML_URI {
        return Ok("xml".into());
    }
    if uri == XMLNS_URI {
        return Err("XML namespace xmlns cannot be declared".into());
    }
    let base = if uri == ANDROID_URI { "android" } else { "ns" };
    let usable = |name: &str| prefix_binding(prefixes, name).map(|bound| bound == uri).unwrap_or(true);
    if usable(base) {
        return Ok(base.to_string());
    }
    for index in 2..4096 {
        charge_deadline()?;
        let candidate = format!("{base}{index}");
        if usable(&candidate) {
            return Ok(candidate);
        }
    }
    let last = format!("{base}4096");
    if usable(&last) {
        return Ok(last);
    }
    Err("binary XML has no available namespace prefix".into())
}

fn foreground_service_type(data: u32) -> String {
    const FLAGS: &[(u32, &str)] = &[
        (0x40000000, "specialUse"),
        (0x2000, "mediaProcessing"),
        (0x800, "shortService"),
        (0x400, "systemExempted"),
        (0x200, "remoteMessaging"),
        (0x100, "health"),
        (0x80, "microphone"),
        (0x40, "camera"),
        (0x20, "mediaProjection"),
        (0x10, "connectedDevice"),
        (0x8, "location"),
        (0x4, "phoneCall"),
        (0x2, "mediaPlayback"),
        (0x1, "dataSync"),
    ];
    if data == 0 {
        return "none".into();
    }
    let mut names = Vec::new();
    let mut left = data;
    for (bit, name) in FLAGS {
        if data & bit != 0 {
            names.push(*name);
            left &= !bit;
        }
    }
    let mut text = names.join("|");
    if left != 0 {
        let hex = format!("0x{left:x}");
        if text.is_empty() { text = hex; } else { text = format!("{text}|{hex}"); }
    }
    text
}

fn typed_value(pool: &[String], name: &str, data_type: u8, data: u32) -> Result<String, String> {
    if name == "foregroundServiceType" && matches!(data_type, 0x10 | 0x11) {
        return Ok(foreground_service_type(data));
    }
    Ok(match data_type {
        // data 0 is undefined (@null). data 1 is explicitly empty (@empty).
        0x00 => match data {
            0 => "@null".into(),
            1 => "@empty".into(),
            other => format!("@type0:0x{other:x}"),
        },
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x03 => string_required(pool, data as i32, "string attribute")?,
        0x04 => java_f32(f32::from_bits(data)),
        0x05 => complex(data, &["px", "dp", "sp", "pt", "in", "mm"], 1),
        0x06 => complex(data, &["%", "%p"], 100),
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:x}"),
        0x12 => if data == 0 { "false" } else { "true" }.into(),
        0x1c => format!("#{data:08x}"),
        0x1d => format!("#{:06x}", data & 0xffffff),
        0x1e => format!("#{:04x}", data & 0xffff),
        0x1f => format!("#{:03x}", data & 0xfff),
        other => format!("@type{other}:0x{data:x}"),
    })
}

fn complex(data: u32, units: &[&str], scale: i64) -> String {
    let unit = (data & 0xf) as usize;
    let radix = ((data >> 4) & 0x3) as usize;
    let mantissa = i64::from((data as i32) >> 8).saturating_mul(scale);
    let denom = [1i64, 128, 32_768, 8_388_608][radix];
    let suffix = units.get(unit).copied().unwrap_or("?");
    format!("{}{suffix}", format_ratio(mantissa, denom))
}

fn format_ratio(mantissa: i64, denom: i64) -> String {
    if mantissa == 0 || denom <= 0 {
        return "0".into();
    }
    let negative = mantissa < 0;
    let mag = mantissa.unsigned_abs();
    let denom = denom as u64;
    let whole = mag / denom;
    let mut frac = mag % denom;
    let mut text = if negative { format!("-{whole}") } else { whole.to_string() };
    if frac == 0 {
        return text;
    }
    text.push('.');
    for _ in 0..24 {
        frac = frac.saturating_mul(10);
        let digit = frac / denom;
        text.push(char::from(b'0' + digit as u8));
        frac %= denom;
        if frac == 0 {
            break;
        }
    }
    text
}

fn same_f32(text: &str, value: f32) -> bool {
    text.parse::<f32>().ok().is_some_and(|parsed| parsed.to_bits() == value.to_bits())
}

fn java_f32(value: f32) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() { "-Infinity" } else { "Infinity" }.into();
    }
    // Shortest round trip. A fixed nine fractional digits flushes 1e-10 to zero.
    let mut text = format!("{value:?}");
    if !text.contains('.') && !text.contains('e') && !text.contains('E') {
        let with_decimal = format!("{text}.0");
        if same_f32(&with_decimal, value) {
            text = with_decimal;
        }
    }
    if same_f32(&text, value) {
        return text;
    }
    for precision in 0..=16 {
        let candidate = format!("{value:.precision$e}");
        if same_f32(&candidate, value) {
            return candidate;
        }
    }
    format!("{value:.16e}")
}

fn namespace_pair(file: &[u8], at: usize, header_size: usize, pool: &[String]) -> Result<(String, String), String> {
    if header_size < 16 {
        return Err("binary XML node header is shorter than 16 bytes".into());
    }
    let chunk_size = u32_at(file, field_at(at, 4)?)? as usize;
    let ext_end = header_size.checked_add(8).ok_or("binary XML namespace chunk is truncated")?;
    if ext_end > chunk_size {
        return Err("binary XML namespace chunk is truncated".into());
    }
    let ext = at.checked_add(header_size).ok_or("binary XML namespace chunk is truncated")?;
    let uri_at = ext.checked_add(4).ok_or("binary XML namespace chunk is truncated")?;
    Ok((
        string_or_empty(pool, i32_at(file, ext)?)?,
        string_or_empty(pool, i32_at(file, uri_at)?)?,
    ))
}

fn cdata_text(file: &[u8], at: usize, header_size: usize, pool: &[String], budget: &mut TextBudget) -> Result<String, String> {
    if header_size < 16 {
        return Err("binary XML node header is shorter than 16 bytes".into());
    }
    let chunk_size = u32_at(file, field_at(at, 4)?)? as usize;
    // The text extension is a string reference plus an 8-byte typed value.
    let need = header_size.checked_add(12).ok_or("binary XML text chunk is truncated")?;
    if need > chunk_size {
        return Err("binary XML text chunk is missing its typed value".into());
    }
    let ext = at.checked_add(header_size).ok_or("binary XML text chunk is truncated")?;
    let text = string_required(pool, i32_at(file, ext)?, "text")?;
    require_xml_chars(&text, "text")?;
    let value_at = ext.checked_add(4).ok_or("binary XML text chunk is truncated")?;
    let value_size = u16_at(file, value_at)?;
    let typed = usize::from(value_size);
    if typed < 8 {
        return Err("binary XML text typed value is shorter than 8 bytes".into());
    }
    let chunk_end = at.checked_add(chunk_size).ok_or("binary XML text chunk is truncated")?;
    if value_at.checked_add(typed).ok_or("binary XML text chunk is truncated")? > chunk_end {
        return Err("binary XML text chunk is missing its typed value".into());
    }
    budget.copy(text.len())?;
    Ok(text)
}

fn require_xml_chars(text: &str, what: &str) -> Result<(), String> {
    if text.chars().all(is_xml_char) {
        return Ok(());
    }
    Err(format!("binary XML {what} contains a character that is not legal"))
}

fn require_ncname(text: &str, what: &str) -> Result<(), String> {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) if is_name_start(first) && chars.all(is_name_char) => Ok(()),
        _ => Err(format!("binary XML {what} is not a legal XML name")),
    }
}

fn validate_namespace_name(prefix: &str, uri: &str) -> Result<(), String> {
    if !prefix.is_empty() {
        require_ncname(prefix, "namespace prefix")?;
    }
    require_xml_chars(prefix, "namespace prefix")?;
    require_xml_chars(uri, "namespace")?;
    reserved_namespace_binding(prefix, uri)
}

fn reserved_namespace_binding(prefix: &str, uri: &str) -> Result<(), String> {
    if prefix == "xmlns" {
        return Err("XML prefix xmlns is reserved".into());
    }
    if prefix == "xml" {
        if uri == XML_URI {
            return Ok(());
        }
        return Err("XML prefix xml is bound to the wrong namespace".into());
    }
    if uri == XML_URI || uri == XMLNS_URI {
        return Err("XML namespace is bound to the wrong prefix".into());
    }
    Ok(())
}

fn string_required(pool: &[String], index: i32, what: &str) -> Result<String, String> {
    if index < 0 {
        return Err(format!("binary XML {what} index is missing"));
    }
    pool.get(index as usize).cloned().ok_or_else(|| format!("binary XML {what} index {index} is outside the string pool"))
}

fn string_or_empty(pool: &[String], index: i32) -> Result<String, String> {
    if index < 0 {
        return Ok(String::new());
    }
    string_required(pool, index, "namespace")
}

fn read_utf8(file: &[u8], mut at: usize, end: usize) -> Result<String, String> {
    let (chars, next) = utf_length(file, at, end)?;
    at = next;
    let (bytes, next) = utf_length(file, at, end)?;
    at = next;
    let stop = at.checked_add(bytes).ok_or("UTF-8 string overflows")?;
    if stop >= end {
        return Err("UTF-8 string extends outside the pool".into());
    }
    let raw = &file[at..stop];
    if file.get(stop) != Some(&0) {
        return Err("UTF-8 string is not NUL terminated".into());
    }
    let text = decode_utf8_modified(raw)?;
    if text.encode_utf16().count() != chars {
        return Err("UTF-8 string length does not match its decoded UTF-16 length".into());
    }
    Ok(text)
}

fn read_utf16(file: &[u8], mut at: usize, end: usize) -> Result<String, String> {
    let (units, next) = utf16_length(file, at, end)?;
    at = next;
    let bytes = units.checked_mul(2).ok_or("UTF-16 string overflows")?;
    let stop = at.checked_add(bytes).ok_or("UTF-16 string overflows")?;
    if stop.checked_add(2).ok_or("UTF-16 string overflows")? > end {
        return Err("UTF-16 string extends outside the pool".into());
    }
    let mut words = Vec::with_capacity(units);
    let mut cursor = at;
    for _ in 0..units {
        charge_deadline()?;
        let next = cursor.checked_add(2).ok_or("UTF-16 string overflows")?;
        let bytes = file.get(cursor..next).ok_or("UTF-16 string extends outside the pool")?;
        let bytes: [u8; 2] = bytes.try_into().map_err(|_| "UTF-16 string is truncated")?;
        words.push(u16::from_le_bytes(bytes));
        cursor = next;
    }
    let term_end = cursor.checked_add(2).ok_or("UTF-16 string overflows")?;
    let term = file.get(cursor..term_end).ok_or("UTF-16 string extends outside the pool")?;
    let term: [u8; 2] = term.try_into().map_err(|_| "UTF-16 string is truncated")?;
    if u16::from_le_bytes(term) != 0 {
        return Err("UTF-16 string is not NUL terminated".into());
    }
    match String::from_utf16(&words) {
        Ok(text) => Ok(text),
        Err(_) => decode_utf16(&words),
    }
}

fn utf_length(file: &[u8], at: usize, end: usize) -> Result<(usize, usize), String> {
    if at >= end {
        return Err("string length is truncated".into());
    }
    let first = file[at];
    if first & 0x80 == 0 {
        let next = at.checked_add(1).ok_or("string length is truncated")?;
        return Ok((first as usize, next));
    }
    let second_at = at.checked_add(1).ok_or("string length is truncated")?;
    if second_at >= end {
        return Err("string length is truncated".into());
    }
    let second = file[second_at];
    let next = second_at.checked_add(1).ok_or("string length is truncated")?;
    Ok((((first as usize & 0x7f) << 8) | second as usize, next))
}

fn utf16_length(file: &[u8], at: usize, end: usize) -> Result<(usize, usize), String> {
    let first_end = at.checked_add(2).ok_or("UTF-16 string length is truncated")?;
    if first_end > end {
        return Err("UTF-16 string length is truncated".into());
    }
    let first_bytes: [u8; 2] = file[at..first_end].try_into().map_err(|_| "UTF-16 string length is truncated")?;
    let first = u16::from_le_bytes(first_bytes);
    if first & 0x8000 == 0 {
        return Ok((first as usize, first_end));
    }
    let second_end = at.checked_add(4).ok_or("UTF-16 string length is truncated")?;
    if second_end > end {
        return Err("UTF-16 string length is truncated".into());
    }
    let second_bytes: [u8; 2] = file[first_end..second_end].try_into().map_err(|_| "UTF-16 string length is truncated")?;
    let second = u16::from_le_bytes(second_bytes);
    Ok(((((first as usize) & 0x7fff) << 16) | second as usize, second_end))
}

fn decode_utf8_modified(raw: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    let mut index = 0;
    while index < raw.len() {
        charge_deadline()?;
        if raw[index] == 0xc0 && index + 1 < raw.len() && raw[index + 1] == 0x80 {
            out.push('\0');
            index += 2;
            continue;
        }
        let rest = &raw[index..];
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    out.push_str(std::str::from_utf8(&rest[..valid]).unwrap());
                    index += valid;
                    if index < raw.len() && raw[index] == 0xc0 && index + 1 < raw.len() && raw[index + 1] == 0x80 {
                        continue;
                    }
                }
                return decode_mutf8(raw);
            }
        }
    }
    Ok(out)
}

/// Decode one Android modified UTF-8 string into standard UTF-8.
///
/// This is the fallback the string-pool readers reach when a strict UTF-8
/// validation refuses a pool string. It accepts the forms Android's string
/// writer emits and no others:
/// - minimal strict UTF-8 of one to four bytes, passed through as written,
///   including the `ED 80..9F` window, which is ordinary U+D000..U+D7FF and
///   is never treated as a surrogate;
/// - the two-byte NUL pair `C0 80`, decoded to U+0000;
/// - a CESU-8 surrogate pair, `ED A0..AF` followed by `ED B0..BF`,
///   recombined into the supplementary code point it names and re-encoded
///   as four-byte UTF-8, which accounts as two UTF-16 units exactly as the
///   pool's character count does.
///
/// Unpaired surrogates are replaced, one U+FFFD each, because Android's
/// writer emits them from lone-surrogate strings and Android's reader
/// accepts them as bare units, while a Rust `String` of valid strict UTF-8
/// cannot hold a lone surrogate. Forms Android's writer never emits are
/// precise errors: overlong encodings, a stray continuation byte, a lead
/// beyond U+10FFFF, an invalid continuation, and a sequence truncated at
/// the end of the buffer. The caller's UTF-16 length check remains the
/// consistency gate, so a replacement that disagrees with the pool's
/// declared length still fails loudly.
pub fn decode_mutf8(raw: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    let mut index = 0;
    while index < raw.len() {
        charge_deadline()?;
        let lead = raw[index];
        if lead < 0x80 {
            // An ASCII run copies in one step; every byte below 0x80 is
            // valid UTF-8 on its own.
            let mut stop = index + 1;
            while stop < raw.len() && raw[stop] < 0x80 {
                stop += 1;
            }
            out.push_str(std::str::from_utf8(&raw[index..stop]).unwrap());
            index = stop;
            continue;
        }
        if lead < 0xc0 {
            // A stray continuation byte where a lead belongs.
            return Err("UTF-8 string leading byte is invalid".into());
        }
        if lead < 0xe0 {
            // Two-byte form. C0 80 is the NUL pair; C0 81..BF and C1 80..BF
            // are overlong; C2..DF are minimal.
            let second = raw.get(index + 1).ok_or("UTF-8 string is truncated")?;
            if second & 0xc0 != 0x80 {
                return Err("UTF-8 string continuation is invalid".into());
            }
            if lead == 0xc0 && *second == 0x80 {
                out.push('\0');
            } else {
                let value = ((lead & 0x1f) as u32) << 6 | (*second & 0x3f) as u32;
                if value < 0x80 {
                    return Err("UTF-8 string contains an overlong form".into());
                }
                out.push(char::from_u32(value).unwrap());
            }
            index += 2;
            continue;
        }
        if lead < 0xf0 {
            // Three-byte form. In the ED window, ED 80..9F is an ordinary
            // character, ED A0..AF is a high surrogate and ED B0..BF is a
            // low surrogate; elsewhere the form is minimal or overlong.
            let first = raw.get(index + 1).ok_or("UTF-8 string is truncated")?;
            if first & 0xc0 != 0x80 {
                return Err("UTF-8 string continuation is invalid".into());
            }
            if lead == 0xed && *first >= 0xa0 {
                let second = raw.get(index + 2).ok_or("UTF-8 string is truncated")?;
                if second & 0xc0 != 0x80 {
                    return Err("UTF-8 string continuation is invalid".into());
                }
                if *first < 0xb0 {
                    // High surrogate. Recombine only with a complete low
                    // surrogate that follows; otherwise replace it.
                    let paired = index + 5 < raw.len()
                        && raw[index + 3] == 0xed
                        && raw[index + 4] & 0xc0 == 0x80
                        && raw[index + 4] >= 0xb0
                        && raw[index + 5] & 0xc0 == 0x80;
                    if paired {
                        let high = 0xd800u32 | ((*first & 0x0f) as u32) << 6 | (*second & 0x3f) as u32;
                        let low = 0xdc00u32
                            | ((raw[index + 4] & 0x0f) as u32) << 6
                            | (raw[index + 5] & 0x3f) as u32;
                        let value = 0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00);
                        out.push(char::from_u32(value).unwrap());
                        index += 6;
                    } else {
                        out.push('\u{fffd}');
                        index += 3;
                    }
                } else {
                    // A low surrogate reached as a lead is unpaired.
                    out.push('\u{fffd}');
                    index += 3;
                }
                continue;
            }
            // Ordinary three-byte form.
            let second = raw.get(index + 2).ok_or("UTF-8 string is truncated")?;
            if second & 0xc0 != 0x80 {
                return Err("UTF-8 string continuation is invalid".into());
            }
            let value = ((lead & 0x0f) as u32) << 12
                | ((*first & 0x3f) as u32) << 6
                | (*second & 0x3f) as u32;
            if value < 0x800 {
                return Err("UTF-8 string contains an overlong form".into());
            }
            out.push(char::from_u32(value).unwrap());
            index += 3;
            continue;
        }
        // Four-byte form. Leads F5..FF name values beyond U+10FFFF.
        if lead > 0xf4 {
            return Err("UTF-8 string leading byte is invalid".into());
        }
        let first = raw.get(index + 1).ok_or("UTF-8 string is truncated")?;
        let second = raw.get(index + 2).ok_or("UTF-8 string is truncated")?;
        let third = raw.get(index + 3).ok_or("UTF-8 string is truncated")?;
        if first & 0xc0 != 0x80 || second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
            return Err("UTF-8 string continuation is invalid".into());
        }
        let value = ((lead & 0x07) as u32) << 18
            | ((*first & 0x3f) as u32) << 12
            | ((*second & 0x3f) as u32) << 6
            | (*third & 0x3f) as u32;
        if value < 0x10000 || value > 0x10ffff {
            return Err("UTF-8 string contains an overlong form".into());
        }
        out.push(char::from_u32(value).unwrap());
        index += 4;
    }
    Ok(out)
}

/// Decode one Android UTF-16 string of code units into standard UTF-8.
///
/// This is the fallback the strict UTF-16 readers reach when
/// `String::from_utf16` refuses a pool string. It accepts every sequence of
/// code units Android's string writer emits and no others:
/// - every BMP code unit outside the surrogate ranges, passed through as the
///   character it names;
/// - a high surrogate `D800..DBFF` immediately followed by a low surrogate
///   `DC00..DFFF`, recombined into the supplementary code point it names,
///   which accounts as two code units exactly as the pool's character count
///   does.
///
/// Unpaired surrogates are replaced, one U+FFFD each, because Android's
/// writer emits them from lone-surrogate strings and Android's reader accepts
/// them as bare units, while a Rust `String` of valid strict UTF-8 cannot hold
/// a lone surrogate. The failure set is empty: every input produces `Ok`, and
/// the output is exactly what `String::from_utf16_lossy` produces. The callers'
/// NUL-termination and pool-bound checks remain the consistency gate, so a
/// replacement that disagrees with the pool's declared length still fails loudly
/// upstream.
pub fn decode_utf16(words: &[u16]) -> Result<String, String> {
    let mut out = String::new();
    let mut index = 0;
    while index < words.len() {
        charge_deadline()?;
        let unit = words[index];
        if unit >= 0xd800 && unit <= 0xdbff {
            // A high surrogate. Recombine only with a complete low surrogate
            // that follows; otherwise replace it.
            let paired = index + 1 < words.len()
                && words[index + 1] >= 0xdc00
                && words[index + 1] <= 0xdfff;
            if paired {
                let value = 0x10000 + ((unit as u32 - 0xd800) << 10) + (words[index + 1] as u32 - 0xdc00);
                out.push(char::from_u32(value).unwrap());
                index += 2;
            } else {
                out.push('\u{fffd}');
                index += 1;
            }
        } else if unit >= 0xdc00 && unit <= 0xdfff {
            // A low surrogate reached as a lead is unpaired.
            out.push('\u{fffd}');
            index += 1;
        } else {
            out.push(char::from_u32(unit as u32).unwrap());
            index += 1;
        }
    }
    Ok(out)
}

fn field_at(base: usize, offset: usize) -> Result<usize, String> {
    base.checked_add(offset).ok_or_else(|| "binary XML offset overflows".into())
}

fn u16_at(file: &[u8], at: usize) -> Result<u16, String> {
    let end = at.checked_add(2).ok_or("truncated little-endian field")?;
    let bytes = file.get(at..end).ok_or("truncated little-endian field")?;
    let bytes: [u8; 2] = bytes.try_into().map_err(|_| "truncated little-endian field")?;
    Ok(u16::from_le_bytes(bytes))
}

fn u32_at(file: &[u8], at: usize) -> Result<u32, String> {
    let end = at.checked_add(4).ok_or("truncated little-endian field")?;
    let bytes = file.get(at..end).ok_or("truncated little-endian field")?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| "truncated little-endian field")?;
    Ok(u32::from_le_bytes(bytes))
}

fn i32_at(file: &[u8], at: usize) -> Result<i32, String> {
    Ok(u32_at(file, at)? as i32)
}

fn reserve_render(out: &str, extra: usize) -> Result<(), String> {
    match out.len().checked_add(extra) {
        Some(next) if next <= MAX_DOCUMENT_TEXT => Ok(()),
        Some(_) => Err("XML rendered text exceeds the document budget".into()),
        None => Err("XML rendered text budget overflows".into()),
    }
}

fn append_raw(out: &mut String, text: &str) -> Result<(), String> {
    reserve_render(out, text.len())?;
    out.push_str(text);
    Ok(())
}

fn append_escaped(out: &mut String, value: &str) -> Result<(), String> {
    let escaped = escape_text(value)?;
    append_raw(out, &escaped)
}

fn escape_attr(value: &str) -> Result<String, String> {
    let mut out = String::new();
    for ch in value.chars() {
        let piece = match ch {
            '&' => "&amp;",
            '"' => "&quot;",
            '<' => "&lt;",
            '>' => "&gt;",
            '\n' => "&#10;",
            '\r' => "&#13;",
            other => {
                if !is_xml_char(other) {
                    return Err("XML rendered text contains a character that is not legal".into());
                }
                reserve_render(&out, other.len_utf8())?;
                out.push(other);
                continue;
            }
        };
        reserve_render(&out, piece.len())?;
        out.push_str(piece);
    }
    Ok(out)
}

fn escape_text(value: &str) -> Result<String, String> {
    escape_attr(value)
}

struct Cursor<'a> {
    text: &'a str,
    index: usize,
    line: u32,
    column: u32,
    offset: u32,
    consumed_empty: bool,
    after_cr: bool,
    copies: usize,
}

impl<'a> Cursor<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.index..]
    }

    fn starts_with(&self, token: &str) -> bool {
        self.rest().starts_with(token)
    }

    fn bump(&mut self) -> Result<char, String> {
        charge_deadline()?;
        let ch = self.rest().chars().next().ok_or("XML ended unexpectedly")?;
        self.index += ch.len_utf8();
        let units = if (ch as u32) > 0xffff { 2 } else { 1 };
        self.offset = self.offset.checked_add(units).ok_or("XML offset overflows a 32-bit source position")?;
        if ch == '\r' {
            self.line = self.line.checked_add(1).ok_or("XML line number overflows")?;
            self.column = 1;
            self.after_cr = true;
        } else if ch == '\n' {
            if !self.after_cr {
                self.line = self.line.checked_add(1).ok_or("XML line number overflows")?;
                self.column = 1;
            }
            self.after_cr = false;
        } else {
            self.after_cr = false;
            self.column = self.column.checked_add(units).ok_or("XML column overflows")?;
        }
        Ok(ch)
    }

    fn charge_copy(&mut self, bytes: usize) -> Result<(), String> {
        self.copies = self.copies.checked_add(bytes).ok_or("XML text budget overflows")?;
        if self.copies > MAX_DOCUMENT_TEXT {
            return Err("XML attribute values and text exceed the document budget".into());
        }
        Ok(())
    }

    fn skip_space(&mut self) -> Result<(), String> {
        while let Some(ch) = self.rest().chars().next() {
            if !is_xml_space(ch) {
                break;
            }
            self.bump()?;
        }
        Ok(())
    }

    fn starts_doctype(&self) -> bool {
        let rest = self.rest();
        let keyword = "<!DOCTYPE";
        if !rest.starts_with(keyword) {
            return false;
        }
        rest[keyword.len()..].chars().next().is_some_and(is_xml_space)
    }

    fn normalize_literal(&mut self, ch: char) -> Result<char, String> {
        if ch != '\r' {
            return Ok(ch);
        }
        if self.rest().starts_with('\n') {
            self.bump()?;
        }
        Ok('\n')
    }

    fn skip_until(&mut self, token: &str) -> Result<(), String> {
        while !self.starts_with(token) {
            if self.rest().is_empty() {
                return Err(format!("XML is missing closing {token}"));
            }
            self.bump()?;
        }
        for _ in token.chars() {
            self.bump()?;
        }
        Ok(())
    }

    fn skip_declaration(&mut self) -> Result<(), String> {
        let mut depth = 0i32;
        let mut quote = None;
        while let Some(ch) = self.rest().chars().next() {
            self.bump()?;
            if let Some(open) = quote {
                if ch == open {
                    quote = None;
                }
                continue;
            }
            match ch {
                '"' | '\'' => quote = Some(ch),
                '<' => {
                    if depth >= 256 {
                        return Err("XML declaration nesting exceeds 256".into());
                    }
                    depth += 1;
                }
                '>' => {
                    if depth == 0 {
                        return Err("XML declaration is unterminated".into());
                    }
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err("XML declaration is unterminated".into())
    }

    fn comment(&mut self) -> Result<(), String> {
        for _ in "<!--".chars() {
            self.bump()?;
        }
        loop {
            if self.starts_with("-->") {
                for _ in "-->".chars() {
                    self.bump()?;
                }
                return Ok(());
            }
            if self.starts_with("--") {
                return Err("XML comment contains '--'".into());
            }
            if self.rest().is_empty() {
                return Err("XML is missing closing -->".into());
            }
            let ch = self.bump()?;
            if !is_xml_char(ch) {
                return Err("XML text contains a character that is not legal".into());
            }
        }
    }

    fn cdata(&mut self) -> Result<String, String> {
        for _ in "<![CDATA[".chars() {
            self.bump()?;
        }
        let start = self.index;
        self.skip_until("]]>")?;
        let end = self.index.checked_sub("]]>".len()).ok_or("XML is missing closing ]]>")?;
        if end < start {
            return Err("XML is missing closing ]]>".into());
        }
        let raw = &self.text[start..end];
        if raw.chars().any(|ch| !is_xml_char(ch)) {
            return Err("XML text contains a character that is not legal".into());
        }
        let value = normalize_eol_string(raw);
        self.charge_copy(value.len())?;
        Ok(value)
    }

    fn start_tag(&mut self, inherited: &[Binding]) -> Result<(Element, Vec<Binding>), String> {
        self.consumed_empty = false;
        let line = self.line;
        let column = self.column;
        let offset = self.offset;
        self.bump()?;
        let (prefix, name) = self.name()?;
        let mut raw = Vec::new();
        let mut lexical = BTreeSet::new();
        loop {
            self.skip_space()?;
            if self.starts_with("/>") {
                self.bump()?;
                self.bump()?;
                self.consumed_empty = true;
                break;
            }
            if self.starts_with(">") {
                self.bump()?;
                break;
            }
            let (attr_prefix, attr_name) = self.name()?;
            self.skip_space()?;
            if !self.starts_with("=") {
                return Err(format!("XML attribute {attr_name} is missing a value"));
            }
            self.bump()?;
            self.skip_space()?;
            let value = self.quoted()?;
            if raw.len() >= 4096 {
                return Err("XML element exceeds 4096 attributes".into());
            }
            let key = (attr_prefix.clone().unwrap_or_default(), attr_name.clone());
            if !lexical.insert(key) {
                return Err(format!("XML attribute {attr_name} is duplicated"));
            }
            raw.push((attr_prefix, attr_name, value));
        }
        let mut introduced = Vec::new();
        for (attr_prefix, attr_name, value) in &raw {
            if attr_prefix.is_none() && attr_name == "xmlns" {
                reserved_namespace_binding("", value)?;
                introduced.push(Binding { prefix: String::new(), uri: value.clone() });
            } else if attr_prefix.as_deref() == Some("xmlns") {
                reserved_namespace_binding(attr_name, value)?;
                introduced.push(Binding { prefix: attr_name.clone(), uri: value.clone() });
            }
        }
        let element_ns = if let Some(prefix) = &prefix {
            lookup_binding(prefix, &introduced, inherited)?
        } else {
            default_binding(&introduced, inherited)
        };
        let mut attrs = Vec::with_capacity(raw.len());
        let mut expanded = BTreeSet::new();
        for (attr_prefix, attr_name, value) in raw {
            if attr_prefix.as_deref() == Some("xmlns") {
                let key = (XMLNS_URI.to_string(), attr_name.clone());
                if !expanded.insert(key) {
                    return Err(format!("XML attribute {attr_name} is duplicated"));
                }
                attrs.push(Attribute { prefix: Some("xmlns".into()), name: attr_name, value, ns: Some(XMLNS_URI.into()) });
                continue;
            }
            if attr_prefix.is_none() && attr_name == "xmlns" {
                let key = (XMLNS_URI.to_string(), "xmlns".to_string());
                if !expanded.insert(key) {
                    return Err("XML attribute xmlns is duplicated".into());
                }
                attrs.push(Attribute { prefix: None, name: attr_name, value, ns: Some(XMLNS_URI.into()) });
                continue;
            }
            let ns = if let Some(prefix) = &attr_prefix {
                lookup_binding(prefix, &introduced, inherited)?
            } else {
                None
            };
            let key = (ns.clone().unwrap_or_default(), attr_name.clone());
            if !expanded.insert(key) {
                return Err(format!("XML attribute {attr_name} is duplicated"));
            }
            attrs.push(Attribute { prefix: attr_prefix, name: attr_name, value, ns });
        }
        Ok((Element { name, prefix, ns: element_ns, attrs, children: Vec::new(), line, column, offset }, introduced))
    }

    fn end_tag(&mut self) -> Result<(Option<String>, String), String> {
        self.bump()?;
        self.bump()?;
        let name = self.name()?;
        self.skip_space()?;
        if !self.starts_with(">") {
            return Err("XML end tag is missing '>'".into());
        }
        self.bump()?;
        Ok(name)
    }

    fn name(&mut self) -> Result<(Option<String>, String), String> {
        let first = self.ncname()?;
        if self.starts_with(":") {
            self.bump()?;
            let local = self.ncname()?;
            if self.starts_with(":") {
                return Err("XML name has more than one colon".into());
            }
            Ok((Some(first), local))
        } else {
            Ok((None, first))
        }
    }

    fn ncname(&mut self) -> Result<String, String> {
        let ch = self.rest().chars().next().ok_or("XML name is empty")?;
        if !is_name_start(ch) {
            return Err(format!("XML name starts with U+{code:04X}", code = ch as u32));
        }
        let mut raw = String::new();
        let first = self.bump()?;
        self.charge_copy(first.len_utf8())?;
        raw.push(first);
        while let Some(ch) = self.rest().chars().next() {
            if ch != ':' && is_name_char(ch) {
                let next = self.bump()?;
                self.charge_copy(next.len_utf8())?;
                raw.push(next);
            } else {
                break;
            }
        }
        Ok(raw)
    }

    fn quoted(&mut self) -> Result<String, String> {
        let quote = self.bump()?;
        if quote != '"' && quote != '\'' {
            return Err("XML attribute value is not quoted".into());
        }
        let mut out = String::new();
        loop {
            let ch = self.bump()?;
            if ch == quote {
                return Ok(out);
            }
            if ch == '<' {
                return Err("XML attribute value contains '<'".into());
            }
            let produced = if ch == '&' {
                self.entity()?
            } else {
                let normalized = self.normalize_literal(ch)?;
                if !is_xml_char(normalized) {
                    return Err("XML text contains a character that is not legal".into());
                }
                if is_xml_space(normalized) { ' ' } else { normalized }
            };
            self.charge_copy(produced.len_utf8())?;
            out.push(produced);
        }
    }

    fn entity(&mut self) -> Result<char, String> {
        let mut raw = String::new();
        loop {
            let ch = self.bump()?;
            if ch == ';' {
                break;
            }
            raw.push(ch);
            if raw.len() > 16 {
                return Err("XML character reference is too long".into());
            }
        }
        Ok(match raw.as_str() {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ if raw.starts_with('#') => {
                let code = if let Some(hex) = raw.strip_prefix("#x").or_else(|| raw.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16)
                } else {
                    raw[1..].parse()
                }
                .map_err(|_| format!("XML character reference &{raw}; is invalid"))?;
                let ch = char::from_u32(code).ok_or_else(|| format!("XML character reference &{raw}; is not a character"))?;
                if !is_xml_char(ch) {
                    return Err(format!("XML character reference &{raw}; is not a legal character"));
                }
                ch
            }
            _ => return Err(format!("XML entity &{raw}; is not supported")),
        })
    }

    fn text_node(&mut self) -> Result<String, String> {
        let mut out = String::new();
        while let Some(ch) = self.rest().chars().next() {
            if ch == '<' {
                break;
            }
            if ch == '>' && out.ends_with("]]") {
                return Err("XML text contains ']]>'".into());
            }
            self.bump()?;
            let produced = if ch == '&' {
                self.entity()?
            } else {
                let normalized = self.normalize_literal(ch)?;
                if !is_xml_char(normalized) {
                    return Err("XML text contains a character that is not legal".into());
                }
                normalized
            };
            self.charge_copy(produced.len_utf8())?;
            out.push(produced);
        }
        Ok(out)
    }
}

fn is_xml_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn normalize_eol_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_xml_char(ch: char) -> bool {
    matches!(ch, '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn is_name_start(ch: char) -> bool {
    matches!(ch,
        'A'..='Z' | 'a'..='z' | '_' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
        | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}' | '\u{2070}'..='\u{218F}'
        | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}'
        | '\u{10000}'..='\u{EFFFF}'
    )
}

fn is_name_char(ch: char) -> bool {
    is_name_start(ch) || matches!(ch, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}')
}

fn skip_bom(cursor: &mut Cursor<'_>) -> Result<(), String> {
    if cursor.starts_with("\u{feff}") {
        cursor.bump()?;
    }
    Ok(())
}
