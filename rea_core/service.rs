//! Standalone local-file inspection service. One JSON value per line on stdin,
//! one JSON value per line on stdout. This crate root carries the JSON layer;
//! the inspection readers live under `application`.
#![allow(dead_code)]
#![allow(clippy::all)]
use std::collections::BTreeMap;

/// Object fields in insertion order. Lookup uses the sorted map.
/// Every mutation updates `order`. There is no `DerefMut` to the map, so
/// `insert`, `remove`, `entry`, and `get_mut` cannot record a key the vector misses.
#[derive(Clone, Debug)]
pub struct JsonObject {
    order: Vec<String>,
    map: BTreeMap<String, Json>,
}

impl PartialEq for JsonObject {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl JsonObject {
    pub fn new() -> Self {
        Self { order: Vec::new(), map: BTreeMap::new() }
    }

    pub fn ordered_pairs(&self) -> Vec<(&str, &Json)> {
        let mut listed = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for key in &self.order {
            if self.map.contains_key(key) && seen.insert(key.clone()) {
                listed.push((key.as_str(), &self.map[key]));
            }
        }
        for (key, value) in &self.map {
            if seen.insert(key.clone()) {
                listed.push((key.as_str(), value));
            }
        }
        listed
    }

    pub fn insert(&mut self, key: String, value: Json) -> Option<Json> {
        let previous = self.map.insert(key.clone(), value);
        if previous.is_none() {
            self.order.push(key);
        }
        previous
    }

    pub fn remove(&mut self, key: &str) -> Option<Json> {
        let removed = self.map.remove(key);
        if removed.is_some() {
            self.order.retain(|item| item != key);
        }
        removed
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.map.get(key)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        self.map.get_mut(key)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.map.clear();
    }

    pub fn keys(&self) -> std::collections::btree_map::Keys<'_, String, Json> {
        self.map.keys()
    }

    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, String, Json> {
        self.map.iter()
    }

    pub fn iter_insertion_order(&self) -> impl Iterator<Item = (&String, &Json)> + '_ {
        self.order.iter().filter_map(|key| self.map.get_key_value(key))
    }

    pub fn iter_mut(&mut self) -> std::collections::btree_map::IterMut<'_, String, Json> {
        self.map.iter_mut()
    }

    pub fn values(&self) -> std::collections::btree_map::Values<'_, String, Json> {
        self.map.values()
    }

    pub fn values_mut(&mut self) -> std::collections::btree_map::ValuesMut<'_, String, Json> {
        self.map.values_mut()
    }

    pub fn entry(&mut self, key: String) -> Entry<'_> {
        if self.map.contains_key(&key) {
            Entry::Occupied(OccupiedEntry { object: self, key })
        } else {
            Entry::Vacant(VacantEntry { object: self, key })
        }
    }
}

pub enum Entry<'a> {
    Occupied(OccupiedEntry<'a>),
    Vacant(VacantEntry<'a>),
}

pub struct OccupiedEntry<'a> {
    object: &'a mut JsonObject,
    key: String,
}

pub struct VacantEntry<'a> {
    object: &'a mut JsonObject,
    key: String,
}

impl<'a> Entry<'a> {
    pub fn key(&self) -> &String {
        match self {
            Entry::Occupied(entry) => entry.key(),
            Entry::Vacant(entry) => entry.key(),
        }
    }

    pub fn or_insert(self, default: Json) -> &'a mut Json {
        match self {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(default),
        }
    }

    pub fn or_insert_with<F: FnOnce() -> Json>(self, default: F) -> &'a mut Json {
        match self {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(default()),
        }
    }

    pub fn or_insert_with_key<F: FnOnce(&String) -> Json>(self, default: F) -> &'a mut Json {
        match self {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let value = default(entry.key());
                entry.insert(value)
            }
        }
    }

    pub fn and_modify<F: FnOnce(&mut Json)>(mut self, function: F) -> Self {
        if let Entry::Occupied(ref mut entry) = self {
            function(entry.get_mut());
        }
        self
    }
}

impl<'a> OccupiedEntry<'a> {
    pub fn key(&self) -> &String {
        &self.key
    }

    pub fn get(&self) -> &Json {
        &self.object.map[&self.key]
    }

    pub fn get_mut(&mut self) -> &mut Json {
        let key = &self.key;
        self.object.map.get_mut(key).expect("occupied entry")
    }

    pub fn into_mut(self) -> &'a mut Json {
        let key = self.key;
        self.object.map.get_mut(&key).expect("occupied entry")
    }

    pub fn insert(&mut self, value: Json) -> Json {
        self.object.map.insert(self.key.clone(), value).expect("occupied entry")
    }

    pub fn remove(self) -> Json {
        let key = self.key;
        self.object.remove(&key).expect("occupied entry")
    }
}

impl<'a> VacantEntry<'a> {
    pub fn key(&self) -> &String {
        &self.key
    }

    pub fn insert(self, value: Json) -> &'a mut Json {
        let key = self.key;
        self.object.insert(key.clone(), value);
        self.object.map.get_mut(&key).expect("vacant insert")
    }
}

impl Default for JsonObject {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for JsonObject {
    type Target = BTreeMap<String, Json>;
    fn deref(&self) -> &BTreeMap<String, Json> {
        &self.map
    }
}

impl std::ops::Index<&str> for JsonObject {
    type Output = Json;
    fn index(&self, index: &str) -> &Json {
        self.map.get(index).expect("no entry found for key")
    }
}

impl std::ops::IndexMut<&str> for JsonObject {
    fn index_mut(&mut self, index: &str) -> &mut Json {
        self.map.get_mut(index).expect("no entry found for key")
    }
}

impl std::ops::Index<&String> for JsonObject {
    type Output = Json;
    fn index(&self, index: &String) -> &Json {
        &self[index.as_str()]
    }
}

impl std::ops::IndexMut<&String> for JsonObject {
    fn index_mut(&mut self, index: &String) -> &mut Json {
        self.map.get_mut(index.as_str()).expect("no entry found for key")
    }
}

impl Extend<(String, Json)> for JsonObject {
    fn extend<I: IntoIterator<Item = (String, Json)>>(&mut self, iter: I) {
        for (key, value) in iter {
            self.insert(key, value);
        }
    }
}

impl FromIterator<(String, Json)> for JsonObject {
    fn from_iter<I: IntoIterator<Item = (String, Json)>>(iter: I) -> Self {
        let mut object = Self::new();
        for (key, value) in iter {
            object.insert(key, value);
        }
        object
    }
}

impl From<BTreeMap<String, Json>> for JsonObject {
    fn from(map: BTreeMap<String, Json>) -> Self {
        let mut object = Self::new();
        for (key, value) in map {
            object.insert(key, value);
        }
        object
    }
}

impl<'a> IntoIterator for &'a JsonObject {
    type Item = (&'a String, &'a Json);
    type IntoIter = std::collections::btree_map::Iter<'a, String, Json>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<'a> IntoIterator for &'a mut JsonObject {
    type Item = (&'a String, &'a mut Json);
    type IntoIter = std::collections::btree_map::IterMut<'a, String, Json>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter_mut()
    }
}

impl IntoIterator for JsonObject {
    type Item = (String, Json);
    type IntoIter = std::collections::btree_map::IntoIter<String, Json>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.into_iter()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(JsonObject),
}
use Json::*;
pub type Result<T> = std::result::Result<T, String>;
impl Json {
    pub fn get(&self, k: &str) -> Result<&Json> {
        if let Obj(o) = self {
            o.get(k).ok_or_else(|| format!("Missing {k}"))
        } else {
            Err("Expected object".into())
        }
    }
    pub fn text(&self) -> Result<&str> {
        if let Str(s) = self {
            Ok(s)
        } else {
            Err("Expected text".into())
        }
    }
    pub fn array(&self) -> Result<&Vec<Json>> {
        if let Arr(v) = self {
            Ok(v)
        } else {
            Err("Expected array".into())
        }
    }
    pub fn bool(&self) -> Result<bool> {
        if let Bool(flag) = self {
            Ok(*flag)
        } else {
            Err("Expected a boolean".into())
        }
    }
    pub fn string(&self) -> String {
        // Heap frames keep the walk off the call stack. Every node is written;
        // a deep value is never replaced with a stand-in.
        enum Frame<'a> {
            Value(&'a Json),
            Mark(&'static str),
            Key(&'a str),
        }
        let mut out = String::new();
        let mut stack = vec![Frame::Value(self)];
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Mark(text) => out.push_str(text),
                Frame::Key(key) => {
                    out.push_str(&quote(key));
                    out.push(':');
                }
                Frame::Value(value) => match value {
                    Null => out.push_str("null"),
                    Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
                    Num(text) => out.push_str(text),
                    Str(text) => out.push_str(&quote(text)),
                    Arr(items) => {
                        out.push('[');
                        stack.push(Frame::Mark("]"));
                        for index in (0..items.len()).rev() {
                            stack.push(Frame::Value(&items[index]));
                            if index > 0 {
                                stack.push(Frame::Mark(","));
                            }
                        }
                    }
                    Obj(fields) => {
                        out.push('{');
                        stack.push(Frame::Mark("}"));
                        let mut listed: Vec<&str> = Vec::new();
                        for key in &fields.order {
                            if fields.map.contains_key(key) && !listed.contains(&key.as_str()) {
                                listed.push(key.as_str());
                            }
                        }
                        for key in fields.map.keys() {
                            if !listed.contains(&key.as_str()) {
                                listed.push(key.as_str());
                            }
                        }
                        for index in (0..listed.len()).rev() {
                            let key = listed[index];
                            let item = &fields.map[key];
                            stack.push(Frame::Value(item));
                            stack.push(Frame::Key(key));
                            if index > 0 {
                                stack.push(Frame::Mark(","));
                            }
                        }
                    }
                },
            }
        }
        out
    }
}
fn obj(fields: Vec<(&str, Json)>) -> Json {
    Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
fn s(v: &str) -> Json {
    Str(v.into())
}
fn quote(v: &str) -> String {
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }
    fn take(&mut self, c: u8) -> bool {
        self.ws();
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn hex(&mut self) -> Result<u32> {
        let Some(end) = self.i.checked_add(4) else {
            return Err("Short unicode escape".into());
        };
        if end > self.b.len() {
            return Err("Short unicode escape".into());
        }
        let v = std::str::from_utf8(&self.b[self.i..end]).map_err(|_| "Invalid unicode")?;
        self.i = end;
        u32::from_str_radix(v, 16).map_err(|_| "Invalid unicode escape".into())
    }
    fn str(&mut self) -> Result<String> {
        if !self.take(b'"') {
            return Err("Expected quoted text".into());
        }
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or("Unterminated text")?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|_| "Invalid UTF-8".into()),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("Missing escape")?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(10),
                        b'r' => out.push(13),
                        b't' => out.push(9),
                        b'u' => {
                            let mut n = self.hex()?;
                            if (0xd800..=0xdbff).contains(&n) {
                                let Some(mark) = self.i.checked_add(2) else {
                                    return Err("Missing surrogate".into());
                                };
                                if self.b.get(self.i..mark) != Some(b"\\u".as_slice()) {
                                    return Err("Missing surrogate".into());
                                }
                                self.i = mark;
                                let low = self.hex()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("Invalid surrogate".into());
                                }
                                n = 0x10000 + ((n - 0xd800) << 10) + (low - 0xdc00);
                            }
                            let c = char::from_u32(n).ok_or("Invalid unicode scalar")?;
                            let mut buf = [0; 4];
                            out.extend(c.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("Invalid escape".into()),
                    }
                }
                0..=31 => return Err("Unescaped control character".into()),
                _ => out.push(c),
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json> {
        if depth > 64 {
            return Err("JSON nesting limit exceeded".into());
        }
        self.ws();
        match self.b.get(self.i).copied() {
            Some(b'"') => Ok(Str(self.str()?)),
            Some(b'{') => {
                self.i += 1;
                let mut m = JsonObject::new();
                if self.take(b'}') {
                    return Ok(Obj(m));
                }
                loop {
                    let k = self.str()?;
                    if !self.take(b':') {
                        return Err("Missing colon".into());
                    }
                    let v = self.value(depth + 1)?;
                    if m.insert(k, v).is_some() {
                        return Err("Duplicate JSON field".into());
                    }
                    if self.take(b'}') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err("Missing comma".into());
                    }
                }
                Ok(Obj(m))
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.take(b']') {
                    return Ok(Arr(v));
                }
                loop {
                    v.push(self.value(depth + 1)?);
                    if self.take(b']') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err("Missing comma".into());
                    }
                }
                Ok(Arr(v))
            }
            Some(b't') => self.literal(b"true", Bool(true)),
            Some(b'f') => self.literal(b"false", Bool(false)),
            Some(b'n') => self.literal(b"null", Null),
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                match self.b.get(self.i) {
                    Some(b'0') => self.i += 1,
                    Some(b'1'..=b'9') => {
                        while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                            self.i += 1
                        }
                    }
                    _ => return Err("Invalid number".into()),
                }
                if self.b.get(self.i) == Some(&b'.') {
                    self.i += 1;
                    let n = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1
                    }
                    if self.i == n {
                        return Err("Missing fraction".into());
                    }
                }
                if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
                    self.i += 1;
                    if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                        self.i += 1
                    }
                    let n = self.i;
                    while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1
                    }
                    if self.i == n {
                        return Err("Missing exponent".into());
                    }
                }
                let digits = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "Invalid number")?;
                Ok(Num(digits.into()))
            }
            _ => Err("Invalid JSON value".into()),
        }
    }
    fn literal(&mut self, w: &[u8], v: Json) -> Result<Json> {
        let Some(end) = self.i.checked_add(w.len()) else {
            return Err("Invalid literal".into());
        };
        if self.b.get(self.i..end) != Some(w) {
            return Err("Invalid literal".into());
        }
        self.i = end;
        Ok(v)
    }
}
fn parse(text: &str) -> Result<Json> {
    if text.len() > 8 * 1024 * 1024 {
        return Err("JSON exceeds 8 MiB".into());
    }
    parse_within(text, text.len())
}

/// Parse one JSON document whose caller already enforced a larger byte cap.
pub(crate) fn parse_within(text: &str, max: usize) -> Result<Json> {
    if text.len() > max {
        return Err(format!("JSON exceeds {max} bytes"));
    }
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err("Trailing JSON data".into());
    }
    Ok(v)
}
fn field<'a>(j: &'a Json, k: &str) -> Result<&'a str> {
    j.get(k)?.text()
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    match value {
        Obj(fields) => fields.get(key).unwrap_or(&Null),
        _ => &Null,
    }
}
fn text(value: &Json, key: &str) -> String {
    get(value, key).text().unwrap_or("").to_string()
}
fn number(value: &Json, key: &str) -> i64 {
    match get(value, key) {
        Num(raw) | Str(raw) => raw.parse().unwrap_or(0),
        _ => 0,
    }
}
fn boolean(value: &Json, key: &str) -> bool {
    match get(value, key) {
        Bool(flag) => *flag,
        Str(raw) => *raw == *"true",
        _ => false,
    }
}

pub type LaneCall = fn(&str, &Json) -> Result<Json>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LaneRecord {
    pub magic: u64,
    pub tools: &'static [&'static str],
    pub call: LaneCall,
}

pub const LANE_MAGIC: u64 = 0x5245_414C_414E_4501;

#[macro_export]
macro_rules! register_lane {
    ($tools:expr, $call:expr) => {
        const _: () = {
            #[used]
            #[allow(non_upper_case_globals)]
            #[cfg_attr(not(target_vendor = "apple"), link_section = ".rlane$b")]
            static REA_LANE_REGISTRAR: unsafe extern "C" fn() = {
                unsafe extern "C" fn register() {
                    $crate::submit_lane($tools, $call);
                }
                register
            };
        };
    };
}

pub fn submit_lane(tools: &'static [&'static str], call: LaneCall) {
    let mut lanes = lane_sink().lock().unwrap_or_else(|poison| poison.into_inner());
    if lanes.iter().any(|lane| std::ptr::eq(lane.tools, tools) && std::ptr::fn_addr_eq(lane.call, call)) {
        return;
    }
    lanes.push(LaneRecord { magic: LANE_MAGIC, tools, call });
}

fn lane_sink() -> &'static std::sync::Mutex<Vec<LaneRecord>> {
    static SINK: std::sync::OnceLock<std::sync::Mutex<Vec<LaneRecord>>> = std::sync::OnceLock::new();
    SINK.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

pub(crate) fn lane_for(name: &str) -> Option<LaneCall> {
    registered_lanes().iter().find_map(|lane| {
        (lane.magic == LANE_MAGIC && lane.tools.iter().any(|tool| *tool == name)).then_some(lane.call)
    })
}

fn lane(tools: &'static [&'static str], call: LaneCall) -> LaneRecord {
    LaneRecord { magic: LANE_MAGIC, tools, call }
}

const NATIVE_INSTRUCTION_TOOLS: &[&str] = &["inspect_native_instruction"];

fn native_instruction_call(tool: &str, args: &Json) -> Result<Json> {
    if document_is_arm64(args) {
        a64_decode::call(tool, args)
    } else {
        x86_decode::call(tool, args)
    }
}

const CLASSIFY_BYTES: usize = 16 * 1024;
const FAT_ARCH_CAP: usize = 256;
const PE_HEADER_BUDGET: u64 = 1024 * 1024;

fn document_is_arm64(args: &Json) -> bool {
    // A call that names no document is answered from the session document
    // when the session has one open, so the decoder is chosen for the
    // document the session actually holds.
    let session_path;
    let path = match args.get("document") {
        Ok(value) => match value.text() {
            Ok(found) if !found.is_empty() => found,
            _ => return false,
        },
        Err(_) => match crate::session_db::active_document() {
            Some(document) => {
                session_path = document.path.to_string_lossy().into_owned();
                session_path.as_str()
            }
            None => return false,
        },
    };
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut header = [0u8; CLASSIFY_BYTES];
    let count = std::io::Read::read(&mut file, &mut header).unwrap_or(0);
    let prefix = &header[..count];
    if image_is_arm64(prefix) {
        return true;
    }
    pe_header_past_prefix(prefix) && pe_machine_at(&mut file, prefix)
}

fn image_is_arm64(bytes: &[u8]) -> bool {
    elf_is_aarch64(bytes) || thin_macho_is_arm64(bytes) || fat_macho_has_arm64(bytes) || pe_is_arm64(bytes)
}

fn elf_is_aarch64(bytes: &[u8]) -> bool {
    if bytes.len() < 20 || !bytes.starts_with(b"\x7fELF") || bytes[4] != 2 {
        return false;
    }
    let machine = match bytes[5] {
        1 => u16::from_le_bytes([bytes[18], bytes[19]]),
        2 => u16::from_be_bytes([bytes[18], bytes[19]]),
        _ => return false,
    };
    machine == 183
}

fn thin_macho_is_arm64(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let little = matches!(magic, 0xcefaedfe | 0xcffaedfe);
    let big = matches!(magic, 0xfeedface | 0xfeedfacf);
    if !little && !big {
        return false;
    }
    let cpu = if little {
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
    } else {
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
    };
    cpu == 0x0100_000c
}

fn fat_layout(bytes: &[u8]) -> Option<(bool, usize)> {
    if bytes.len() < 8 {
        return None;
    }
    match [bytes[0], bytes[1], bytes[2], bytes[3]] {
        [0xca, 0xfe, 0xba, 0xbe] => Some((false, 20)),
        [0xca, 0xfe, 0xba, 0xbf] => Some((false, 32)),
        [0xbe, 0xba, 0xfe, 0xca] => Some((true, 20)),
        [0xbf, 0xba, 0xfe, 0xca] => Some((true, 32)),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let end = at.checked_add(4)?;
    let raw = bytes.get(at..end)?;
    let packed = [raw[0], raw[1], raw[2], raw[3]];
    Some(if little { u32::from_le_bytes(packed) } else { u32::from_be_bytes(packed) })
}

fn fat_macho_has_arm64(bytes: &[u8]) -> bool {
    let Some((little, entry)) = fat_layout(bytes) else { return false };
    let Some(count) = read_u32(bytes, 4, little) else { return false };
    if count == 0 {
        return false;
    }
    let visible = bytes.len().saturating_sub(8) / entry;
    let scan = (count as usize).min(visible).min(FAT_ARCH_CAP);
    for index in 0..scan {
        let Some(at) = 8usize.checked_add(index.saturating_mul(entry)) else { return false };
        let Some(cpu) = read_u32(bytes, at, little) else { return false };
        if cpu == 0x0100_000c {
            return true;
        }
    }
    false
}

fn pe_is_arm64(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") {
        return false;
    }
    let lfanew = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    let Some(end) = lfanew.checked_add(6) else { return false };
    if end > bytes.len() {
        return false;
    }
    pe_machine_bytes(&bytes[lfanew..end])
}

fn pe_machine_bytes(sig: &[u8]) -> bool {
    if sig.len() < 6 || &sig[0..4] != b"PE\0\0" {
        return false;
    }
    let machine = u16::from_le_bytes([sig[4], sig[5]]);
    matches!(machine, 0xaa64 | 0xa641 | 0xa64e)
}

fn pe_header_past_prefix(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") {
        return false;
    }
    let lfanew = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    lfanew.checked_add(6).map(|end| end > bytes.len()).unwrap_or(true)
}

fn pe_machine_at(file: &mut std::fs::File, prefix: &[u8]) -> bool {
    if prefix.len() < 0x40 {
        return false;
    }
    let lfanew = u32::from_le_bytes([prefix[0x3c], prefix[0x3d], prefix[0x3e], prefix[0x3f]]) as u64;
    if lfanew > PE_HEADER_BUDGET || lfanew.checked_add(6).is_none() {
        return false;
    }
    if lfanew.saturating_add(6) <= prefix.len() as u64 {
        let at = lfanew as usize;
        return pe_machine_bytes(&prefix[at..at + 6]);
    }
    if std::io::Seek::seek(file, std::io::SeekFrom::Start(lfanew)).is_err() {
        return false;
    }
    let mut sig = [0u8; 6];
    if std::io::Read::read(file, &mut sig).unwrap_or(0) < 6 {
        return false;
    }
    pe_machine_bytes(&sig)
}

fn production_lanes() -> Vec<LaneRecord> {
    vec![
        lane(plist::TOOLS, plist::call),
        lane(jvm::TOOLS, jvm::call),
        lane(oci_image_layout::TOOLS, oci_image_layout::call),
        lane(keyed_archive::TOOLS, keyed_archive::call),
        lane(nib::TOOLS, nib::call),
        lane(car::TOOLS, car::call),
        lane(codesign::TOOLS, codesign::call),
        lane(ipa::TOOLS, ipa::call),
        lane(strings_index::TOOLS, strings_index::call),
        lane(yara_matches::TOOLS, yara_matches::call),
        lane(spectral::TOOLS, spectral::call),
        lane(audio_decode::TOOLS, audio_decode::call),
        lane(demangle::TOOLS, demangle::call),
        lane(objc_meta::TOOLS, objc_meta::call),
        lane(swift_meta::TOOLS, swift_meta::call),
        lane(application::js_unpack::TOOLS, application::js_unpack::call),
        lane(application::js_evidence::TOOLS, application::js_evidence::call),
        lane(application::dotnet_evidence::TOOLS, application::dotnet_evidence::call),
        lane(application::ml_graph::TOOLS, application::ml_graph::call),
        lane(image_load::TOOLS, image_load::call),
        lane(NATIVE_INSTRUCTION_TOOLS, native_instruction_call),
        lane(axml::TOOLS, axml::call),
        lane(apk::TOOLS, apk::call),
        lane(dex_model::TOOLS, dex_model::call),
        lane(adb_client::TOOLS, adb_client::call),
        lane(owner_device::TOOLS, owner_device::call),
        lane(tv_control::TOOLS, tv_control::call),
        lane(proc_trace::TOOLS, proc_trace::call),
        lane(cdp_client::TOOLS, cdp_client::call),
        lane(v8_inspector::TOOLS, v8_inspector::call),
        lane(dissect::TOOLS, dissect::call),
        lane(usb_driver::TOOLS, usb_driver::call),
        lane(firmware_extract::TOOLS, firmware_extract::call),
        lane(tls_keylog::TOOLS, tls_keylog::call),
        lane(procedures::TOOLS, procedures::call),
        lane(calls::TOOLS, calls::call),
        lane(instrumentation::TOOLS, instrumentation::call),
        lane(debug_session::TOOLS, debug_session::call),
        lane(analysis_session::TOOLS, analysis_session::call),
        lane(decompiler_client::TOOLS, decompiler_client::call),
        lane(unknowns::TOOLS, unknowns::call),
        lane(evidence_bundle::TOOLS, evidence_bundle::call),
        evidence_bundle::reconstruction_lane(),
        lane(build_capture::TOOLS, build_capture::call),
        lane(compare_artifacts::TOOLS, compare_artifacts::call),
        lane(electron_web::TOOLS, electron_web::call),
        lane(desktop_app::TOOLS, desktop_app::call),
        lane(firmware_kernel::TOOLS, firmware_kernel::call),
        lane(artifact_formats::TOOLS, artifact_formats::call),
        lane(access_engine::TOOLS, access_engine::call),
        lane(program_graph::TOOLS, program_graph::call),
        lane(handoff::TOOLS, handoff::call),
        // The study lane publishes its six tools here, not only through the
        // `register_lane!` registrar in `study.rs`. That registrar lives in
        // the `.rlane` section, and the section is read only on Windows
        // (`lane_section` returns nothing elsewhere), so on this platform the
        // list below is the only path by which a lane reaches the dispatcher.
        lane(study::TOOLS, study::call),
        // The WASM function-body reader: a single lane that decompiles one
        // function of a module in process, reading the bytes and nothing else.
        lane(wasm_body::TOOLS, wasm_body::call),
        // The CIL method-body decompiler: a single lane that reads one
        // managed PE image in process and decompiles one method from its
        // bytes and nothing else.
        lane(cil::TOOLS, cil::call),
        // The durable sweep/job model: parameterized sweep jobs over the
        // shipped bytecode tools, written under the data root so a sweep
        // survives the process that started it.
        lane(sweep::TOOLS, sweep::call),
        // The LAN wake primitive: one lane that puts a wake packet on the
        // local network and then reports whether the target answered.
        lane(lan_wake::TOOLS, lan_wake::call),
        // The keyed LAN frame codec: UDP discovery, a status probe and a
        // control plan over the row's AES-128 envelope. REA probes and
        // plans; it never performs the device write.
        lane(keyed_lan::TOOLS, keyed_lan::call),
        // The IoT device mapping lane: the per-device map store, the bounded
        // port probe that establishes a map, the prior art and how-to notes a
        // plan cites, the plan that takes a device and a goal, and the
        // network map merged from the per-device maps. REA maps and plans;
        // the agent connects.
        lane(device_map::TOOLS, device_map::call),
        lane(port_probe::TOOLS, port_probe::call),
        lane(prior_art::TOOLS, prior_art::call),
        lane(how_to_notes::TOOLS, how_to_notes::call),
        lane(iot_plan::TOOLS, iot_plan::call),
        lane(network_map::TOOLS, network_map::call),

        // The failure loop: when REA cannot work out how to reach a device it
        // writes the unmapped-device report from the observations the map
        // recorded, and emits the suggested ledger row beside it. REA never
        // edits the ledger; the outer loop reads the row.
        lane(unmapped_report::TOOLS, unmapped_report::call),

        // The exploration/campaign object: the A1 exploration-graph root
        // (the explore_* tools over one append-only SHA-256 hash-chained
        // journal) and the A8 lease pair, written under the data root so a
        // campaign or a lease survives the process that started it.
        lane(exploration::TOOLS, exploration::call),
        // The parity fold: eight read-only inspection tools published here,
        // not only through the `register_lane!` registrar in
        // `parity_tools/mod.rs`. That registrar lives in the `.rlane`
        // section, and the section is read only on Windows, so on this
        // platform the list below is the only path by which the lane
        // reaches the dispatcher.
        lane(parity_tools::TOOLS, parity_tools::call),
        // The zword parity fold: the two tools that close the remaining
        // delta against the upstream zword v0.2.2 MCP surface, adjudicated
        // tool by tool for lane RC-GAP71C-1. define_function is the only
        // writer in the lane: it saves user-stated function starts under
        // the session's data root, keyed by the document's SHA-256.
        lane(zword_tools::TOOLS, zword_tools::call),

        // The Layer 1 persistent workshop: REA as the library and the
        // workshop. Six tools over one durable run — a round loop that
        // refines workshop artifacts through the measured schedule, audits
        // each candidate with five deterministic checks, scores it, and
        // keeps, reverts or promotes it against a last-known-good snapshot.
        lane(workshop::TOOLS, workshop::call),
        // The C8-1 remainder: eight unlanded tools of the REA
        // 7.0.0→7.1.0 npm-delta (GAP-7.1(a)), published here and through
        // the `register_lane!` registrar in `c81_tools/mod.rs`.
        lane(c81_tools::TOOLS, c81_tools::call),
        // BUILD.md Phase 9: offensive adversarial input generation wired to
        // REA's own symbolic path constraint solver and concrete emulator.
        lane(adversarial::TOOLS, adversarial::call),
    ]
}

fn registered_lanes() -> &'static [LaneRecord] {
    use std::sync::OnceLock;
    static LANES: OnceLock<Vec<LaneRecord>> = OnceLock::new();
    LANES.get_or_init(|| {
        collect_linked_lanes();
        for record in production_lanes() {
            submit_lane(record.tools, record.call);
        }
        let mut lanes = lane_sink().lock().unwrap_or_else(|poison| poison.into_inner()).clone();
        // The analysis-view projection has to win over the interface lane, which
        // also publishes inspect_analysis_view. Linked registrars are collected
        // first, so this one-tool lane is inserted at the front afterwards.
        lanes.insert(0, lane(procedures::ANALYSIS_VIEW_TOOLS, procedures::call));
        lanes
    }).as_slice()
}

fn collect_linked_lanes() {
    let Some((start, len)) = lane_section() else { return };
    let step = std::mem::size_of::<usize>();
    if step == 0 || len < step {
        return;
    }
    let count = len / step;
    let origin = start as usize;
    for index in 0..count {
        let Some(byte_at) = index.checked_mul(step).and_then(|offset| origin.checked_add(offset)) else { return };
        if !range_in_module(byte_at, step) {
            return;
        }
        let slot = unsafe { (byte_at as *const usize).read_unaligned() };
        if slot == 0 || !pointer_in_module(slot) {
            continue;
        }
        let register: unsafe extern "C" fn() = unsafe { std::mem::transmute(slot) };
        unsafe { register() };
    }
}

fn pointer_in_module(address: usize) -> bool {
    range_in_module(address, 1)
}

fn range_in_module(address: usize, len: usize) -> bool {
    let Some((base, span)) = module_span() else { return false };
    let Some(end) = address.checked_add(len) else { return false };
    let Some(limit) = base.checked_add(span) else { return false };
    address >= base && end <= limit
}

fn module_span() -> Option<(usize, usize)> {
    #[cfg(windows)]
    {
        mapped_image().map(|image| (image.base as usize, image.span))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
struct MappedImage {
    base: *const u8,
    span: usize,
    lfanew: usize,
    sections: usize,
    optional: usize,
}

#[cfg(windows)]
fn mapped_image() -> Option<MappedImage> {
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as *const u8;
    if base.is_null() {
        return None;
    }
    let dos = read_mapped(base, 0, 0x40, usize::MAX)?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as usize;
    if !(0x40..=4096).contains(&lfanew) {
        return None;
    }
    let nt = read_mapped(base, lfanew, 0x58, usize::MAX)?;
    if &nt[0..4] != b"PE\0\0" {
        return None;
    }
    let optional = u16::from_le_bytes([nt[20], nt[21]]) as usize;
    if !(0x3c..=4096).contains(&optional) {
        return None;
    }
    let size = u32::from_le_bytes([nt[0x50], nt[0x51], nt[0x52], nt[0x53]]) as usize;
    let header_end = lfanew.checked_add(24)?.checked_add(optional)?;
    if size < header_end || size > 0x8000_0000 {
        return None;
    }
    let sections = u16::from_le_bytes([nt[6], nt[7]]) as usize;
    Some(MappedImage { base, span: size, lfanew, sections, optional })
}

#[cfg(windows)]
fn read_mapped(base: *const u8, at: usize, len: usize, span: usize) -> Option<Vec<u8>> {
    if len == 0 || at.checked_add(len)? > span {
        return None;
    }
    let addr = (base as usize).checked_add(at)?;
    let mut buf = vec![0u8; len];
    unsafe { std::ptr::copy_nonoverlapping(addr as *const u8, buf.as_mut_ptr(), len) };
    Some(buf)
}

fn lane_section() -> Option<(*const u8, usize)> {
    #[cfg(windows)]
    {
        let image = mapped_image()?;
        let count = image.sections.min(96);
        if count == 0 {
            return None;
        }
        let table = image.lfanew.checked_add(24)?.checked_add(image.optional)?;
        let table_bytes = count.checked_mul(40)?;
        let headers = read_mapped(image.base, table, table_bytes, image.span)?;
        for index in 0..count {
            let at = index * 40;
            let name = headers.get(at..at + 8)?;
            if !name.starts_with(b".rlane") {
                continue;
            }
            let virtual_size = u32::from_le_bytes(headers.get(at + 8..at + 12)?.try_into().ok()?) as usize;
            let virtual_address = u32::from_le_bytes(headers.get(at + 12..at + 16)?.try_into().ok()?) as usize;
            let va_end = virtual_address.checked_add(virtual_size)?;
            if virtual_size == 0 || va_end > image.span {
                return None;
            }
            let slot = (image.base as usize).checked_add(virtual_address)?;
            return Some((slot as *const u8, virtual_size));
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut std::ffi::c_void;
}

#[path = "plist.rs"]
mod plist;
#[path = "jvm.rs"]
mod jvm;
#[path = "oci_image_layout.rs"]
mod oci_image_layout;
#[path = "ipa.rs"]
mod ipa;
#[path = "keyed_archive.rs"]
mod keyed_archive;
#[path = "keyed_lan.rs"]
mod keyed_lan;
#[path = "nib.rs"]
mod nib;
#[path = "car.rs"]
mod car;
#[path = "codesign.rs"]
mod codesign;
#[path = "strings_index.rs"]
mod strings_index;
#[path = "yara_matches.rs"]
mod yara_matches;
#[path = "spectral.rs"]
mod spectral;
#[path = "audio_decode.rs"]
mod audio_decode;
#[path = "demangle.rs"]
mod demangle;
#[path = "objc_meta.rs"]
mod objc_meta;
#[path = "swift_meta.rs"]
mod swift_meta;
// The parity fold: eight tools that close the REA delta against the
// upstream SoTA parity floor, in one lane over plain objects.
#[path = "parity_tools/mod.rs"]
mod parity_tools;
// The zword parity fold: the two tools that close the remaining delta
// against the upstream zword v0.2.2 MCP surface (reference clone at
// commit 026c080): define_function and i64_inspect.
#[path = "zword_tools/mod.rs"]
mod zword_tools;
// The C8-1 remainder of the REA 7.0.0→7.1.0 npm-delta: the eight
// unlanded tools that close GAP-7.1(a), in one lane over plain objects.
#[path = "c81_tools/mod.rs"]
mod c81_tools;
// BUILD.md Phase 9: adversarial input generation and differential emulation
// verification harness (generate_adversarial_inputs).
#[path = "emulation/adversarial.rs"]
mod adversarial;

mod host_fs;
mod application;
mod wasm_interface;
#[path = "wasm_body.rs"]
mod wasm_body;
#[path = "cil.rs"]
mod cil;
#[path = "sweep.rs"]
mod sweep;
pub(crate) mod mcp_server;
pub use mcp_server::exchange;
pub(crate) mod session_db;
#[path = "build_computer.rs"]
pub(crate) mod build_computer;
#[path = "image_load.rs"]
mod image_load;
#[path = "x86_decode.rs"]
mod x86_decode;
#[path = "a64_decode.rs"]
mod a64_decode;
#[path = "axml.rs"]
mod axml;
#[path = "arsc.rs"]
mod arsc;
#[path = "apk.rs"]
mod apk;
#[path = "dex_model.rs"]
mod dex_model;
#[path = "adb_client.rs"]
mod adb_client;
#[path = "proc_trace.rs"]
mod proc_trace;
#[path = "cdp_client.rs"]
mod cdp_client;
#[path = "x25519.rs"]
mod x25519;
#[path = "tls_client.rs"]
mod tls_client;
#[path = "v8_inspector.rs"]
mod v8_inspector;
#[path = "dissect.rs"]
mod dissect;
#[path = "usb_driver.rs"]
mod usb_driver;
#[path = "firmware_extract.rs"]
mod firmware_extract;
#[path = "zstd_codec.rs"]
pub(crate) mod zstd_codec;
#[path = "tls_keylog.rs"]
mod tls_keylog;
#[path = "procedures.rs"]
mod procedures;
#[path = "calls.rs"]
mod calls;
#[path = "instrumentation.rs"]
mod instrumentation;
#[path = "debug_session.rs"]
mod debug_session;
#[path = "analysis_session.rs"]
mod analysis_session;
#[path = "debug_console.rs"]
mod debug_console;
#[path = "decompiler_client.rs"]
mod decompiler_client;

// One compilation unit for the product's own TLS client. The same source
// used to be attached privately under three roots (the decompiler client,
// the owner device client and the access engine), so rustc analysed three
// independent copies and each copy reported as unused the items that the
// other two copies still used. One shared unit keeps every call site, so
// each item stays reachable from the crate as a whole.
#[path = "decompiler_client/tls_transport.rs"]
pub(crate) mod tls_transport;
#[path = "unknowns.rs"]
mod unknowns;
#[path = "evidence_bundle.rs"]
pub(crate) mod evidence_bundle;
#[path = "build_capture.rs"]
mod build_capture;
#[path = "runner_conformance.rs"]
pub(crate) mod runner_conformance;
#[path = "compare_artifacts.rs"]
mod compare_artifacts;
#[path = "comparison_status.rs"]
mod comparison_status;
#[path = "electron_web.rs"]
mod electron_web;
#[path = "desktop_app.rs"]
mod desktop_app;
#[path = "firmware_kernel.rs"]
mod firmware_kernel;
#[path = "artifact_formats.rs"]
mod artifact_formats;
#[path = "added_handlers.rs"]
mod added_handlers;
#[path = "overlay_pe.rs"]
mod overlay_pe;
#[path = "unwind_pe.rs"]
mod unwind_pe;
#[path = "macho_function_starts.rs"]
mod macho_function_starts;
#[path = "firmware_vectors.rs"]
mod firmware_vectors;
#[path = "esp_nvs.rs"]
mod esp_nvs;
#[path = "ctype_parser.rs"]
mod ctype_parser;
#[path = "capability_loop.rs"]
mod capability_loop;
#[path = "loop_guard.rs"]
mod loop_guard;
#[path = "handoff.rs"]
mod handoff;
#[path = "cli/mod.rs"]
mod cli;

#[path = "root_hygiene.rs"]
mod root_hygiene;

#[cfg(test)]
#[path = "parity_gate.rs"]
mod parity_gate;

#[cfg(test)]
#[path = "build_stamp.rs"]
mod build_stamp;

#[path = "schema_dialect.rs"]
mod schema_dialect;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|name| matches!(name.as_str(), "build-capture-controller" | "launch-desktop-application" | "stop-desktop-application" | "list-home-files" | "run-isolated-reader")) {
        let result = build_capture::guest::dispatch(&args[0], args.get(1).map(String::as_str).unwrap_or("run"), &args[2..]);
        match result {
            Ok(value) => println!("{}", value.string()),
            Err(error) => { eprintln!("{error}"); println!("{{\"error\":{}}}", s(&error).string()); std::process::exit(1); }
        }
        return;
    }
    if cli::is_builtin(&args) || args.first().is_some_and(|name| cli::is_command(name)) {
        let status = cli::run(args);
        if status != 0 {
            std::process::exit(status);
        }
        return;
    }
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

/// GAP-7.3(c): the usage line names the binary actually invoked. The basename
/// of argv[0] is that name; an empty, absent, or basename-less argv[0] falls
/// back to "rea-service", the installed artifact's name.
fn program_name_from(argv0: Option<&std::ffi::OsStr>) -> String {
    argv0
        .map(std::path::Path::new)
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "rea-service".to_string())
}

fn invoked_program_name() -> String {
    program_name_from(std::env::args_os().next().as_deref())
}

fn usage_text(program: &str) -> String {
    format!(
        "{program} [--mcp | --mcp-http PORT [--bind ADDRESS]] [--data-dir PATH]\n  --bind ADDRESS  HTTP listen IP address (IPv4 or IPv6); also configurable with REA_MCP_BIND.\n                  Defaults to 127.0.0.1. REA_MCP_TOKEN is optional; when set, clients\n                  send it as Authorization: Bearer <token>."
    )
}

fn run() -> Result<()> {
    use std::path::PathBuf;

    // Saved provider preferences are defaults for the environment: apply them
    // before any provider adapter reads the environment, so a preference the
    // analyst saved reaches the provider that reads it. A saved preference
    // never overrides a value the environment already holds.
    crate::application::provider_preferences::apply_to_environment();

    let mut args = std::env::args_os().skip(1);
    let Some(mode) = args.next() else {
        return application::serve_local();
    };
    if mode == "--help" {
        println!("{}", usage_text(&invoked_program_name()));
        return Ok(());
    }
    let port = match mode.to_str() {
        Some("--mcp" | "--mcp-stdio" | "mcp") => None,
        Some("--mcp-http") => Some(
            args.next()
                .and_then(|value| value.to_str()?.parse::<u16>().ok())
                .ok_or("--mcp-http requires a port from 0 to 65535")?,
        ),
        _ => return Err("Use --help for supported arguments".into()),
    };
    let mut root = std::env::var_os("REA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("analysis-data"));
    let mut bind: Option<std::net::IpAddr> = match std::env::var("REA_MCP_BIND") {
        Ok(value) if !value.trim().is_empty() => Some(value.trim().parse().map_err(|_| format!("REA_MCP_BIND {value:?} is not an IP address"))?),
        _ => None,
    };
    while let Some(option) = args.next() {
        if option == "--bind" {
            let value = args.next().ok_or("--bind requires an IP address")?;
            let text = value.to_str().ok_or("--bind requires an IP address")?.to_owned();
            bind = Some(text.parse().map_err(|_| format!("--bind {text:?} is not an IP address"))?);
            continue;
        }
        if option != "--data-dir" {
            return Err(format!("Unknown option {option:?}"));
        }
        root = PathBuf::from(args.next().ok_or("--data-dir requires a path")?);
    }
    match (port, bind) {
        (Some(port), Some(address)) => mcp_server::serve_http_on(root, address, port),
        (Some(port), None) => mcp_server::serve_http(root, port),
        (None, _) => mcp_server::serve_stdio(root),
    }
}

#[path = "owner_device.rs"]
mod owner_device;
#[path = "access_engine.rs"]
mod access_engine;
#[path = "study.rs"]
mod study;
#[path = "program_graph.rs"]
mod program_graph;
#[path = "tv_control.rs"]
mod tv_control;
#[path = "lan_wake.rs"]
mod lan_wake;
#[path = "device_map.rs"]
mod device_map;
#[path = "port_probe.rs"]
mod port_probe;
#[path = "prior_art.rs"]
mod prior_art;
#[path = "how_to_notes.rs"]
mod how_to_notes;
#[path = "iot_plan.rs"]
mod iot_plan;
#[path = "network_map.rs"]
mod network_map;
#[path = "unmapped_report.rs"]
mod unmapped_report;
#[path = "workshop/mod.rs"]
mod workshop;

/// The Phase 3 store tests.
///
/// The recipe store must preserve a field this build does not know, and the
/// secret store must keep a secret out of the published bytes while the
/// store itself never becomes a gate: a corrupt store degrades, it never
/// fails.
#[cfg(test)]
mod p3_store_tests {
    use std::fs;
    use std::path::PathBuf;

    use crate::Json;
    use crate::Json::{Arr, Num, Str};
    use crate::access_engine::{learned, secrets};
    use crate::plist::{obj, s};

    /// The data root this test owns, and the shared REA_DATA_DIR lock held
    /// for the test body's whole life.
    ///
    /// REA_DATA_DIR is process-global, and every other test that switches it
    /// (the perf lease bench, the exploration tests, the exploration-handoff
    /// rounds, the lattice tests) holds crate::perf::REA_DATA_DIR_TEST_LOCK
    /// across its switch. Without the lock this test's root is another test's
    /// open app mid-body, and this test's root is another switcher's mid-body.
    /// The root is claimed unconditionally rather than through a one-shot
    /// initializer: another test module in this binary sets the same
    /// environment variable, and a one-shot initializer would let that other
    /// module's root win. The guard is returned, exactly as lattice.rs
    /// root_dir does, so each call site binds it for the body's lifetime.
    fn p3_root(tag: &str) -> (PathBuf, std::sync::MutexGuard<'static, ()>) {
        let guard = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let directory = crate::root_hygiene::test_fixture_root(&format!("p3-{tag}"));
        std::env::set_var("REA_DATA_DIR", &directory);
        (directory, guard)
    }

    /// The text of one field, whether the document carries it as a string or
    /// as a number.
    fn field_text(document: &Json, key: &str) -> String {
        match document.get(key) {
            Ok(Str(text)) => text.clone(),
            Ok(Num(raw)) => raw.clone(),
            _ => String::new(),
        }
    }

    /// The number of entries in one array field.
    fn field_len(document: &Json, key: &str) -> usize {
        match document.get(key) {
            Ok(Arr(items)) => items.len(),
            _ => 0,
        }
    }

    /// A recipe field this build does not know survives the write, and a
    /// second write that does not carry it does not drop it either.
    #[test]
    fn p3_a_recipe_keeps_a_field_this_build_does_not_know() {
        let (_p3_env, _p3_guard) = p3_root("extra-field");
        let first = obj(vec![
            ("target", s("10.0.0.1")),
            ("endpoint", s("10.0.0.1:443")),
            ("host", s("10.0.0.1")),
            ("port", Num("443".to_owned())),
            ("transport", s("tcp")),
            ("protocol", s("https")),
            ("grammar_ref", s("grammar/telnet-grammar.json")),
            ("trust_pin_der_b64", s("MIIBpDCCAY2gAwIBAgIB")),
        ]);
        let outcome = learned::remember(&first);
        assert!(
            outcome.contains("written"),
            "the recipe was not written: {outcome}"
        );

        let stored = learned::load();
        assert_eq!(stored.len(), 1, "the store holds exactly one recipe");
        assert_eq!(
            field_text(&stored[0], "grammar_ref"),
            "grammar/telnet-grammar.json",
            "the unknown field did not survive the write"
        );
        assert_eq!(
            field_text(&stored[0], "trust_pin_der_b64"),
            "MIIBpDCCAY2gAwIBAgIB",
            "the unknown pin did not survive the write"
        );

        // A second write for the same endpoint, carrying none of those fields,
        // must not drop them: the store merges into the record it holds.
        let second = obj(vec![
            ("target", s("10.0.0.1")),
            ("endpoint", s("10.0.0.1:443")),
            ("protocol", s("https")),
        ]);
        let outcome = learned::remember(&second);
        assert!(
            outcome.contains("written"),
            "the second recipe was not written: {outcome}"
        );

        let stored = learned::load();
        assert_eq!(
            stored.len(),
            1,
            "a second write for the same endpoint replaced the record"
        );
        assert_eq!(
            field_text(&stored[0], "grammar_ref"),
            "grammar/telnet-grammar.json",
            "the second write dropped the unknown field"
        );
        assert_eq!(
            field_text(&stored[0], "trust_pin_der_b64"),
            "MIIBpDCCAY2gAwIBAgIB",
            "the second write dropped the unknown pin"
        );
        assert_eq!(
            field_text(&stored[0], "host"),
            "10.0.0.1",
            "the second write dropped the field the first one carried"
        );
    }

    /// Two recipes for two endpoints both survive the write: the store holds
    /// records, not one record.
    #[test]
    fn p3_two_recipes_both_survive_the_write() {
        let (_p3_env, _p3_guard) = p3_root("two-records");
        assert!(
            learned::MAX_RECORDS >= 2,
            "the store cannot hold two records"
        );
        for (host, port) in [("10.0.0.1", 80), ("10.0.0.2", 8080)] {
            let record = obj(vec![
                ("target", s(host)),
                ("endpoint", s(&format!("{host}:{port}"))),
                ("host", s(host)),
                ("port", Num(port.to_string())),
                ("transport", s("tcp")),
                ("protocol", s("http")),
            ]);
            let outcome = learned::remember(&record);
            assert!(
                outcome.contains("written"),
                "the recipe for {host} was not written: {outcome}"
            );
        }

        let stored = learned::load();
        assert_eq!(stored.len(), 2, "both recipes survived the write");
        let mut endpoints: Vec<String> = stored
            .iter()
            .map(|record| field_text(record, "endpoint"))
            .collect();
        endpoints.sort();
        assert_eq!(
            endpoints,
            vec![
                "10.0.0.1:80".to_owned(),
                "10.0.0.2:8080".to_owned()
            ],
            "the store did not hold both endpoints"
        );
    }

    /// A stored secret never reaches the published bytes, while the text
    /// around it does.
    #[test]
    fn p3_a_stored_secret_never_reaches_the_published_bytes() {
        let (_p3_env, _p3_guard) = p3_root("redact");
        let secret = "S3CR3T-VALUE-9f2a";
        let reference = secrets::put("p3/credential", secret).expect("the secret is stored");
        assert!(
            !reference.contains(secret),
            "the store echoed the secret back: {reference}"
        );
        assert_eq!(
            secrets::get("p3/credential").as_deref(),
            Some(secret),
            "the secret did not come back"
        );
        assert!(secrets::present("p3/credential"), "the secret is not present");

        let published = obj(vec![
            (
                "note",
                s(&format!("connect with {secret} to the host")),
            ),
            ("exact", s(secret)),
            ("nested", obj(vec![("deep", s(secret))])),
        ]);
        let redacted = secrets::redact(published);
        let bytes = redacted.string();
        assert!(
            !bytes.contains(secret),
            "the secret survived redaction: {bytes}"
        );
        assert!(
            bytes.contains("connect with credential_ref:"),
            "the text before the secret did not survive: {bytes}"
        );
        assert!(
            bytes.contains(" to the host"),
            "the text after the secret did not survive: {bytes}"
        );
        assert!(
            !bytes.contains("credential_ref:p3/credential}"),
            "the exact match was not replaced by a reference: {bytes}"
        );

        // A value that is exactly the secret becomes the reference itself.
        let exact = redacted.get("exact").expect("the exact field is present");
        assert_eq!(
            field_text(exact, "credential_ref"),
            "p3/credential",
            "the exact match did not become a credential reference"
        );
        assert_eq!(
            field_len(exact, "credential_ref"),
            0,
            "the exact match is not an array"
        );

        // A nested value is redacted as well.
        let nested = redacted.get("nested").expect("the nested field is present");
        let deep = nested.get("deep").expect("the nested value is present");
        assert_eq!(
            field_text(deep, "credential_ref"),
            "p3/credential",
            "the nested secret did not become a credential reference"
        );
    }

    /// The secret store is private on disk: only its owner can read it.
    #[test]
    fn p3_the_secret_store_is_private_on_disk() {
        use std::os::unix::fs::PermissionsExt;

        let (_p3_env, _p3_guard) = p3_root("mode");
        secrets::put("p3/mode", "a stored value").expect("the secret is stored");
        let path = secrets::store_path();
        assert!(path.exists(), "the secret store was not written");
        assert!(
            secrets::mode_is_private(&path),
            "the secret store does not carry the private mode"
        );
        let mode = fs::metadata(&path)
            .expect("the secret store can be read")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the secret store mode is {mode:o}, not 600");
    }

    /// A corrupt store never blocks the engine: it degrades to an empty
    /// store, and the listing still answers.
    #[test]
    fn p3_a_corrupt_store_never_blocks_the_engine() {
        let (_p3_env, _p3_guard) = p3_root("corrupt");
        let recipes = learned::store_path();
        let secrets_path = secrets::store_path();
        for path in [&recipes, &secrets_path] {
            let directory = path.parent().expect("the store path has a directory");
            fs::create_dir_all(directory).expect("the store directory can be created");
            fs::write(path, b"{ this is not a document")
                .expect("the corrupt store can be written");
        }

        assert!(
            learned::load().is_empty(),
            "a corrupt recipe store must read as empty"
        );
        assert!(
            secrets::get("p3/anything").is_none(),
            "a corrupt secret store must read as empty"
        );

        let listed = crate::access_engine::call("list_learned_access", &obj(vec![]));
        let listed = match listed {
            Ok(value) => value,
            Err(reason) => panic!("a corrupt store blocked the engine: {reason}"),
        };
        assert_eq!(
            field_len(&listed, "records"),
            0,
            "the listing answered with records it does not hold"
        );
        assert_eq!(
            field_text(&listed, "shown"),
            "0",
            "the listing did not report an empty store"
        );
    }
}

#[path = "identify_native_toolchain.rs"]
mod identify_native_toolchain;
#[path = "inspect_baml/mod.rs"]
mod inspect_baml;
#[path = "exploration.rs"]
mod exploration;
#[path = "perf.rs"]
mod perf;
#[path = "health_receipt.rs"]
mod health_receipt;
#[path = "wss.rs"]
mod wss;
#[path = "wol.rs"]
mod wol;
#[path = "inspect_uniffi_library.rs"]
mod inspect_uniffi_library;

#[cfg(test)]
mod gap73c_usage_line_tests {
    use super::{invoked_program_name, program_name_from, usage_text};
    use std::ffi::OsStr;

    // GAP-7.3(c): the usage line names the binary actually invoked (the
    // basename of argv[0]) instead of the stale "subject-inspect" name; an
    // empty, absent, or basename-less argv[0] falls back to the installed
    // artifact's name. The full println! capture lives outside this harness:
    // libtest owns argv in a --test binary (seven_command_parity's
    // child-process pattern reuses the test binary, whose argv is libtest's),
    // so the production-binary --help capture is a verification step; this
    // test pins the logic and the wiring 1:1.
    #[test]
    fn usage_line_names_the_invoked_binary() {
        // The argv[0] basename reaches the usage line verbatim.
        assert_eq!(
            program_name_from(Some(OsStr::new("/usr/local/bin/rea-service"))),
            "rea-service"
        );
        assert_eq!(program_name_from(Some(OsStr::new("./rea-mcp"))), "rea-mcp");
        assert_eq!(
            program_name_from(Some(OsStr::new("rea-service.exe"))),
            "rea-service.exe"
        );
        // An empty, absent, or basename-less argv[0] falls back.
        assert_eq!(program_name_from(None), "rea-service");
        assert_eq!(program_name_from(Some(OsStr::new(""))), "rea-service");
        assert_eq!(program_name_from(Some(OsStr::new("/"))), "rea-service");

        // The usage text carries the given program name and never the stale one.
        let text = usage_text("rea-service");
        assert!(
            text.starts_with("rea-service [--mcp | --mcp-http PORT"),
            "usage must start with the program name: {text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("subject-inspect"),
            "the stale program name must be gone from usage: {text}"
        );
        assert!(
            text.contains("--data-dir PATH"),
            "the data-dir option must stay documented"
        );
        assert!(
            text.contains("REA_MCP_TOKEN"),
            "the token note must stay documented"
        );

        // The wiring: the live process's own usage derives from its argv[0].
        let live = invoked_program_name();
        assert_eq!(
            live,
            program_name_from(std::env::args_os().next().as_deref()),
            "invoked_program_name must be the argv[0] basename"
        );
        assert!(!live.is_empty(), "the invoked name must never be empty");
    }
}
// ============================================================================
// RC-GAP9FOLD-1 discrimination probe (the base-fails proof).
//
// This fragment is appended byte-identically to BOTH the tip tree and a
// scratch copy of the base tree 62ca3b7 by the discrimination harness. It
// references only items that exist identically in both trees: crate::parse,
// crate::Json, the private plist module, the crate::perf environment lock,
// crate::mcp_server::exchange and its EXCHANGE_TEST_LOCK.
//
// On the tip tree all eight parity names are in the embedded catalog and are
// dispatched over the production exchange path. On the base tree none of the
// eight is in the catalog, so dispatch_tool answers the unadvertised-name
// JSON-RPC error and this test fails -- the defect the fold closes.
// ============================================================================
#[cfg(test)]
mod gap9fold_dispatch_probe {
    use crate::Json;
    use crate::Json::Obj;
    use std::path::{Path, PathBuf};
    use std::sync::MutexGuard;

    /// The worktree root, derived from the test binary's own location: the
    /// suite binary lives at <worktree>/scratch/rea-test, so walking up to
    /// the first directory that holds core/service.rs finds the worktree
    /// without any hard-coded absolute path.
    fn gap9fold_worktree_root() -> PathBuf {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            let mut cursor = exe.parent();
            let mut depth = 0;
            while let Some(dir) = cursor {
                candidates.push(dir.to_path_buf());
                if depth == 4 {
                    break;
                }
                cursor = dir.parent();
                depth += 1;
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.clone());
            if let Some(parent) = cwd.parent() {
                candidates.push(parent.to_path_buf());
            }
        }
        for candidate in &candidates {
            if candidate.join("core").join("service.rs").is_file() {
                return candidate.clone();
            }
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    /// One test's private root under <worktree>/scratch, with REA_DATA_DIR
    /// switched under the shared environment lock and held for the whole
    /// body (both gates are returned and must be held until the test ends).
    ///
    /// The root name carries the process id and the clock for the same reason
    /// gap9fold_root's does: the gates serialize test threads inside one
    /// process, but parallel suite processes share this tree's scratch.
    fn gap9fold_probe_root(tag: &str) -> (PathBuf, MutexGuard<'static, ()>, MutexGuard<'static, ()>) {
        let exchange_gate = crate::mcp_server::EXCHANGE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let data_gate = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or(0);
        let directory = crate::root_hygiene::designated_scratch(&gap9fold_worktree_root())
            .join(format!("gap9fold-{tag}-{}-{}", std::process::id(), nanos));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the probe root can be created");
        let data = directory.join("data");
        std::fs::create_dir_all(&data).expect("the probe data root can be created");
        std::env::set_var("REA_DATA_DIR", &data);
        (directory, exchange_gate, data_gate)
    }

    /// One tools/call over the production exchange path.
    fn gap9fold_probe_call(root: &Path, name: &str) -> Json {
        let message = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":{},\"arguments\":{{}}}}}}",
            crate::plist::s(name).string()
        );
        let reply = crate::mcp_server::exchange(root, &message);
        crate::parse(&reply)
            .unwrap_or_else(|error| panic!("the {name} reply does not parse: {error}: {reply}"))
    }

    fn gap9fold_probe_field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
        match value {
            Obj(map) => map.get(key),
            _ => None,
        }
    }

    /// RC-GAP9FOLD-1: all eight parity tool names are admitted and dispatched
    /// over the production exchange path (never answered "not advertised"),
    /// and PARITY.txt carries a checked checkbox line for each. This is the
    /// base-fails proof: against the 62ca3b7 tree this test fails because
    /// none of the eight names is in the base catalog.
    #[test]
    fn all_eight_parity_tools_are_advertised_and_dispatchable() {
        let (root, _exchange_gate, _data_gate) = gap9fold_probe_root("probe");
        const NAMES: [&str; 8] = [
            "inspect_file_strings",
            "inspect_python_wheel",
            "cluster_artifacts",
            "inspect_cargo_manifest",
            "inspect_jvm_members",
            "decompile_jvm_artifact",
            "inspect_jvm_decompiler",
            "verify_solidity_metadata",
        ];
        // Leg 1 (the defect itself): the production dispatch path admits and
        // runs every name; an unadvertised name answers a JSON-RPC error with
        // no result member instead.
        for name in NAMES {
            let reply = gap9fold_probe_call(&root, name);
            assert!(
                gap9fold_probe_field(&reply, "result").is_some(),
                "{name} was not dispatched over the production path: {}",
                reply.string()
            );
        }
        // Leg 2: the parity ledger carries a checked line per name.
        let parity = std::fs::read_to_string(gap9fold_worktree_root().join("PARITY.txt"))
            .expect("PARITY.txt is readable");
        for name in NAMES {
            let marker = format!("[x] {name} ::");
            assert!(
                parity.lines().any(|line| line.starts_with(&marker)),
                "PARITY.txt carries no checked line for {name}"
            );
        }
    }
}// ============================================================================
// RC-GAP9FOLD-1: one named test per parity tool. Each test drives the full
// production MCP path end to end -- exchange() -> catalog admission -> schema
// validation -> registered parity lane -> the tool over a real fixture
// created under the worktree scratch/ -- and asserts the tool's own answer.
// Every fixture root lives under <worktree>/scratch, REA_DATA_DIR is
// switched under the shared environment lock, and no test hard-codes an
// absolute home path. The discrimination probe lives in the separate
// gap9fold_dispatch_probe module so the same fragment can be inserted into
// the base tree for the base-fails proof.
// ============================================================================
#[cfg(test)]
mod gap9fold_tests {
    use crate::Json;
    use crate::Json::{Arr, Bool, Num, Null, Obj, Str};
    use std::path::{Path, PathBuf};
    use std::sync::MutexGuard;

    // ------------------------------------------------------------------
    // Shared plumbing.
    // ------------------------------------------------------------------

    /// The worktree root, derived from the test binary's own location: the
    /// suite binary lives at <worktree>/scratch/rea-test, so walking up to
    /// the first directory that holds core/service.rs finds the worktree
    /// without any hard-coded absolute path.
    fn gap9fold_worktree_root() -> PathBuf {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            let mut cursor = exe.parent();
            let mut depth = 0;
            while let Some(dir) = cursor {
                candidates.push(dir.to_path_buf());
                if depth == 4 {
                    break;
                }
                cursor = dir.parent();
                depth += 1;
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.clone());
            if let Some(parent) = cwd.parent() {
                candidates.push(parent.to_path_buf());
            }
        }
        for candidate in &candidates {
            if candidate.join("core").join("service.rs").is_file() {
                return candidate.clone();
            }
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    /// One test's private root under <worktree>/scratch, with REA_DATA_DIR
    /// switched under the shared environment lock and held for the whole
    /// body (both gates are returned and must be held until the test ends).
    ///
    /// The root name carries the process id and the clock, matching
    /// root_hygiene::test_fixture_root's uniqueness rationale: the two gates
    /// above serialize test threads INSIDE one process, but parallel suite
    /// PROCESSES share this tree's scratch — a fixed per-tag name let one
    /// process wipe or recreate the root under another's in-flight production
    /// call (observed as EEXIST on the output directory under load). The pid
    /// and the clock keep separate processes and repeated calls off each
    /// other's roots.
    fn gap9fold_root(tag: &str) -> (PathBuf, MutexGuard<'static, ()>, MutexGuard<'static, ()>) {
        let exchange_gate = crate::mcp_server::EXCHANGE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let data_gate = crate::perf::REA_DATA_DIR_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or(0);
        let directory = crate::root_hygiene::designated_scratch(&gap9fold_worktree_root())
            .join(format!("gap9fold-{tag}-{}-{}", std::process::id(), nanos));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the test root can be created");
        let data = directory.join("data");
        std::fs::create_dir_all(&data).expect("the test data root can be created");
        std::env::set_var("REA_DATA_DIR", &data);
        (directory, exchange_gate, data_gate)
    }

    /// One tools/call over the production exchange path.
    fn gap9fold_call(root: &Path, name: &str, arguments: &str) -> Json {
        let message = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":{},\"arguments\":{arguments}}}}}",
            crate::plist::s(name).string()
        );
        let reply = crate::mcp_server::exchange(root, &message);
        crate::parse(&reply)
            .unwrap_or_else(|error| panic!("the {name} reply does not parse: {error}: {reply}"))
    }

    fn gap9fold_field<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
        match value {
            Obj(map) => map.get(key),
            _ => None,
        }
    }

    fn gap9fold_get<'a>(value: &'a Json, key: &str) -> &'a Json {
        gap9fold_field(value, key).unwrap_or(&Null)
    }

    /// The structured answer of one successful tool call. A tool error
    /// arrives as isError inside the result with its text in content, so the
    /// refusal text is always quoted in the panic.
    fn gap9fold_answer(reply: &Json, tool: &str) -> Json {
        if let Some(Bool(true)) = gap9fold_field(reply, "isError") {
            panic!("{tool} failed: {}", reply.string());
        }
        match gap9fold_field(reply, "result") {
            Some(result) => {
                if let Some(Bool(true)) = gap9fold_field(result, "isError") {
                    panic!("{tool} refused: {}", result.string());
                }
                match gap9fold_field(result, "structuredContent") {
                    Some(structured @ Obj(_)) => structured.clone(),
                    other => {
                        panic!("{tool} carried no structured object: {other:?} in {}", result.string())
                    }
                }
            }
            None => panic!("{tool} was not dispatched: {}", reply.string()),
        }
    }

    fn gap9fold_text(value: &Json, key: &str) -> Option<String> {
        match gap9fold_field(value, key) {
            Some(Str(text)) => Some(text.clone()),
            _ => None,
        }
    }

    fn gap9fold_num(value: &Json, key: &str) -> Option<String> {
        match gap9fold_field(value, key) {
            Some(Num(raw)) => Some(raw.clone()),
            _ => None,
        }
    }

    fn gap9fold_array<'a>(value: &'a Json, key: &str) -> &'a [Json] {
        match gap9fold_field(value, key) {
            Some(Arr(items)) => items.as_slice(),
            _ => &[],
        }
    }

    fn gap9fold_write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap_or_else(|error| panic!("{} can be written: {error}", path.display()));
    }

    fn gap9fold_hex_to_raw(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|index| {
                u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                    .unwrap_or_else(|error| panic!("the hex fixture parses: {error}"))
            })
            .collect()
    }

    fn gap9fold_push_u2(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn gap9fold_push_utf8(bytes: &mut Vec<u8>, text: &str) {
        bytes.push(1);
        gap9fold_push_u2(bytes, text.len() as u16);
        bytes.extend_from_slice(text.as_bytes());
    }

    /// A minimal but structurally valid class file (major 52) with one field
    /// "count" of descriptor "I" and one method "run" of descriptor "()V".
    /// The constant pool satisfies every valid_reference chain, and the file
    /// ends exactly after the class attributes count so the structural
    /// completeness gate holds.
    fn gap9fold_class_bytes() -> Vec<u8> {
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
        gap9fold_push_u2(&mut bytes, 0); // minor
        gap9fold_push_u2(&mut bytes, 52); // major
        // The pool count is entries + 1: slot 0 is reserved unused, and the
        // production parser reads slots 1..count, so 12 entries need count 13.
        gap9fold_push_u2(&mut bytes, 13);
        gap9fold_push_utf8(&mut bytes, "gap/Gap"); // slot 1
        gap9fold_push_utf8(&mut bytes, "java/lang/Object"); // slot 2
        gap9fold_push_utf8(&mut bytes, "count"); // slot 3
        gap9fold_push_utf8(&mut bytes, "I"); // slot 4
        gap9fold_push_utf8(&mut bytes, "run"); // slot 5
        gap9fold_push_utf8(&mut bytes, "()V"); // slot 6
        bytes.push(7);
        gap9fold_push_u2(&mut bytes, 1); // slot 7: Class -> gap/Gap
        bytes.push(7);
        gap9fold_push_u2(&mut bytes, 2); // slot 8: Class -> java/lang/Object
        bytes.push(12);
        gap9fold_push_u2(&mut bytes, 3);
        gap9fold_push_u2(&mut bytes, 4); // slot 9: NameAndType(count, I)
        bytes.push(12);
        gap9fold_push_u2(&mut bytes, 5);
        gap9fold_push_u2(&mut bytes, 6); // slot 10: NameAndType(run, ()V)
        bytes.push(9);
        gap9fold_push_u2(&mut bytes, 7);
        gap9fold_push_u2(&mut bytes, 9); // slot 11: Fieldref(gap/Gap, count:I)
        bytes.push(10);
        gap9fold_push_u2(&mut bytes, 8);
        gap9fold_push_u2(&mut bytes, 10); // slot 12: Methodref(java/lang/Object, run()V)
        gap9fold_push_u2(&mut bytes, 0x0021); // access flags: public + super
        gap9fold_push_u2(&mut bytes, 7); // this class
        gap9fold_push_u2(&mut bytes, 8); // super class
        gap9fold_push_u2(&mut bytes, 0); // interfaces count
        gap9fold_push_u2(&mut bytes, 1); // fields count
        gap9fold_push_u2(&mut bytes, 0x0001); // field access: public
        gap9fold_push_u2(&mut bytes, 3); // field name index -> "count"
        gap9fold_push_u2(&mut bytes, 4); // field descriptor index -> "I"
        gap9fold_push_u2(&mut bytes, 0); // field attributes count
        gap9fold_push_u2(&mut bytes, 1); // methods count
        gap9fold_push_u2(&mut bytes, 0x0001); // method access: public
        gap9fold_push_u2(&mut bytes, 5); // method name index -> "run"
        gap9fold_push_u2(&mut bytes, 6); // method descriptor index -> "()V"
        gap9fold_push_u2(&mut bytes, 0); // method attributes count
        gap9fold_push_u2(&mut bytes, 0); // class attributes count
        bytes
    }

    /// The fake Vineflower launcher: answers --help with a version line and
    /// writes one .java file into its last argument. Used by both the
    /// decompiler-inspection and decompilation tests; each test sets
    /// REA_VINEFLOWER_COMMAND at the start of its own body so the value it
    /// reads is its own regardless of run order.
    fn gap9fold_fake_vineflower(root: &Path) -> PathBuf {
        let launcher = root.join("vineflower");
        let script = "\
#!/bin/sh
# GAP-9 fold fake Vineflower launcher (test fixture, not product code).
if [ \"$1\" = \"--help\" ]; then
  echo \"Vineflower 9.2.1\"
  exit 0
fi
last=\"\"
for argument in \"$@\"; do
  last=\"$argument\"
done
mkdir -p \"$last\"
printf 'package gap;\\n\\npublic class GapDecompiled {\\n}\\n' > \"$last/GapDecompiled.java\"
exit 0
";
        gap9fold_write(&launcher, script.as_bytes());
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&launcher)
            .expect("the launcher exists")
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&launcher, permissions).expect("the launcher is executable");
        launcher
    }

    // ------------------------------------------------------------------
    // inspect_file_strings.
    // ------------------------------------------------------------------

    /// RC-GAP9FOLD-1: inspect_file_strings over a real NUL-delimited file
    /// finds the marker at its exact file offset with its exact encoding,
    /// reports the whole-file digest and window honestly, and the crate's
    /// SHA-256 primitive matches an externally computed vector.
    #[test]
    fn inspect_file_strings_reports_the_marker_at_its_exact_offset() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("file-strings");
        let bytes: Vec<u8> = [
            b"\x00".as_slice(),
            b"GAPMARKER9FOLD",
            b"\x00",
            b"gap9",
            b"\x00",
            b"short",
            b"\x00",
        ]
        .concat();
        let path = root.join("strings.bin");
        gap9fold_write(&path, &bytes);
        let path_text = path.to_string_lossy().into_owned();

        // The digest primitive itself, against an externally computed vector.
        assert_eq!(
            crate::plist::sha256(b"gap9fold"),
            "ae3d4861ab5c52983cdfa24fec7c7c6cc4c3fb1c640048cc0236934582e36780",
            "the crate SHA-256 primitive matches the external vector"
        );

        let arguments = crate::plist::obj(vec![
            ("path", crate::plist::s(&path_text)),
            ("min_length", crate::plist::n_u64(8)),
            ("encodings", crate::plist::strings(&["utf-8".to_string()])),
        ])
        .string();
        let reply = gap9fold_call(&root, "inspect_file_strings", &arguments);
        let answer = gap9fold_answer(&reply, "inspect_file_strings");

        // The whole-file identity and the selected window.
        let artifact = gap9fold_get(&answer, "artifact");
        assert_eq!(gap9fold_text(artifact, "path").as_deref(), Some(path_text.as_str()));
        assert_eq!(gap9fold_num(artifact, "bytes").as_deref(), Some(bytes.len().to_string().as_str()));
        assert_eq!(
            gap9fold_text(artifact, "sha256").as_deref(),
            Some(crate::plist::sha256(&bytes).as_str()),
            "the whole-file digest is the real digest of the fixture bytes"
        );
        let window = gap9fold_get(&answer, "window");
        assert_eq!(gap9fold_num(window, "offset").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(window, "length").as_deref(), Some(bytes.len().to_string().as_str()));
        assert_eq!(gap9fold_num(&answer, "min_length").as_deref(), Some("8"));
        assert_eq!(
            gap9fold_array(&answer, "encodings").len(),
            1,
            "the selected encoding list is reported back"
        );

        // Exactly one string clears the minimum length: the marker.
        let encoding_counts = gap9fold_array(&answer, "encoding_counts");
        assert_eq!(encoding_counts.len(), 1, "one count per selected encoding");
        assert_eq!(gap9fold_text(&encoding_counts[0], "encoding").as_deref(), Some("utf-8"));
        assert_eq!(gap9fold_num(&encoding_counts[0], "count").as_deref(), Some("1"));
        let strings = gap9fold_array(&answer, "strings");
        assert_eq!(strings.len(), 1, "exactly one string clears the minimum length");
        let found = &strings[0];
        assert_eq!(gap9fold_num(found, "offset").as_deref(), Some("1"), "the marker sits at file offset 1");
        assert_eq!(gap9fold_num(found, "byte_length").as_deref(), Some("14"));
        assert_eq!(gap9fold_text(found, "encoding").as_deref(), Some("utf-8"));
        assert_eq!(gap9fold_num(found, "length").as_deref(), Some("14"));
        assert_eq!(gap9fold_text(found, "value").as_deref(), Some("GAPMARKER9FOLD"));
        assert_eq!(
            gap9fold_array(&answer, "limitations").len(),
            4,
            "the fixed disclosure set is reported"
        );
    }

    // ------------------------------------------------------------------
    // inspect_python_wheel.
    // ------------------------------------------------------------------

    fn gap9fold_crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for index in 0..256u32 {
            let mut value = index;
            for _ in 0..8 {
                value = if value & 1 != 0 { 0xedb8_8320 ^ (value >> 1) } else { value >> 1 };
            }
            table[index as usize] = value;
        }
        let mut crc = 0xffff_ffffu32;
        for byte in data {
            crc = table[((crc ^ (*byte as u32)) & 0xff) as usize] ^ (crc >> 8);
        }
        crc ^ 0xffff_ffff
    }

    fn gap9fold_base64url_unpadded(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHABET[((triple >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((triple >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[((triple >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[(triple & 63) as usize] as char);
            }
        }
        out
    }

    /// A store-only (method 0) ZIP built at the exact little-endian offsets
    /// the production central-directory reader parses.
    fn gap9fold_build_store_only_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut local = Vec::new();
        let mut central = Vec::new();
        let mut offsets: Vec<usize> = Vec::new();
        for (name, data) in entries {
            let name_bytes = name.as_bytes();
            let crc = gap9fold_crc32(data);
            offsets.push(local.len());
            local.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            local.extend_from_slice(&20u16.to_le_bytes()); // version needed
            local.extend_from_slice(&0x0800u16.to_le_bytes()); // flags: UTF-8 names
            local.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            local.extend_from_slice(&0u16.to_le_bytes()); // mod time
            local.extend_from_slice(&0u16.to_le_bytes()); // mod date
            local.extend_from_slice(&crc.to_le_bytes());
            local.extend_from_slice(&(data.len() as u32).to_le_bytes());
            local.extend_from_slice(&(data.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes()); // extra length
            local.extend_from_slice(name_bytes);
            local.extend_from_slice(data);
        }
        let directory_offset = local.len();
        for (index, (name, data)) in entries.iter().enumerate() {
            let name_bytes = name.as_bytes();
            let crc = gap9fold_crc32(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0x0800u16.to_le_bytes()); // flags
            central.extend_from_slice(&0u16.to_le_bytes()); // method
            central.extend_from_slice(&0u16.to_le_bytes()); // mod time
            central.extend_from_slice(&0u16.to_le_bytes()); // mod date
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra length
            central.extend_from_slice(&0u16.to_le_bytes()); // comment length
            central.extend_from_slice(&0u16.to_le_bytes()); // disk number
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
            central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            central.extend_from_slice(&(offsets[index] as u32).to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let mut out = local;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // disk with central directory
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&(directory_offset as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }

    /// RC-GAP9FOLD-1: inspect_python_wheel over a real store-only wheel
    /// verifies every RECORD row by recomputing its SHA-256, reports complete
    /// coverage, parses the wheel metadata and tags, and lists the declared
    /// console script entry point.
    #[test]
    fn inspect_python_wheel_verifies_every_record_row_and_reports_complete_coverage() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("wheel");
        let init = b"__version__ = '1.0.0'\n".to_vec();
        let metadata = b"Metadata-Version: 2.1\nName: gap-demo\nVersion: 1.0.0\nSummary: GAP-9 fold parity fixture\n".to_vec();
        let wheel_header = b"Wheel-Version: 1.0\nGenerator: gap9fold-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n".to_vec();
        let entry_points = b"[console_scripts]\ngap-cli = gap_demo.cli:main\n".to_vec();
        let digest_row = |name: &str, data: &[u8]| {
            format!(
                "{name},sha256={},{}",
                gap9fold_base64url_unpadded(&gap9fold_hex_to_raw(&crate::plist::sha256(data))),
                data.len()
            )
        };
        let record_text = format!(
            "{}\n{}\n{}\n{}\ngap_demo-1.0.0.dist-info/RECORD,,\n",
            digest_row("gap_demo/__init__.py", &init),
            digest_row("gap_demo-1.0.0.dist-info/METADATA", &metadata),
            digest_row("gap_demo-1.0.0.dist-info/WHEEL", &wheel_header),
            digest_row("gap_demo-1.0.0.dist-info/entry_points.txt", &entry_points),
        );
        let record = record_text.into_bytes();
        let zip = gap9fold_build_store_only_zip(&[
            ("gap_demo/__init__.py".to_string(), init),
            ("gap_demo-1.0.0.dist-info/METADATA".to_string(), metadata),
            ("gap_demo-1.0.0.dist-info/WHEEL".to_string(), wheel_header),
            ("gap_demo-1.0.0.dist-info/entry_points.txt".to_string(), entry_points),
            ("gap_demo-1.0.0.dist-info/RECORD".to_string(), record),
        ]);
        let path = root.join("gap_demo-1.0.0-py3-none-any.whl");
        gap9fold_write(&path, &zip);
        let path_text = path.to_string_lossy().into_owned();

        let arguments = crate::plist::obj(vec![("path", crate::plist::s(&path_text))]).string();
        let reply = gap9fold_call(&root, "inspect_python_wheel", &arguments);
        let answer = gap9fold_answer(&reply, "inspect_python_wheel");

        // The whole-file identity.
        let artifact = gap9fold_get(&answer, "artifact");
        assert_eq!(gap9fold_text(artifact, "path").as_deref(), Some(path_text.as_str()));
        assert_eq!(gap9fold_num(artifact, "bytes").as_deref(), Some(zip.len().to_string().as_str()));
        assert_eq!(
            gap9fold_text(artifact, "sha256").as_deref(),
            Some(crate::plist::sha256(&zip).as_str()),
            "the wheel digest is the real digest of the archive bytes"
        );

        // The filename grammar and the tag cross-product.
        let filename = gap9fold_get(&answer, "filename");
        assert_eq!(gap9fold_text(filename, "distribution").as_deref(), Some("gap_demo"));
        assert_eq!(gap9fold_text(filename, "version").as_deref(), Some("1.0.0"));
        assert!(gap9fold_field(filename, "build") == Some(&Null), "no build tag is declared");
        let python_tags = gap9fold_array(filename, "python_tags");
        assert_eq!(python_tags.len(), 1);
        assert!(
            matches!(&python_tags[0], Str(text) if text == "py3"),
            "the filename python tag is py3"
        );
        let wheel = gap9fold_get(&answer, "wheel");
        match gap9fold_field(&wheel, "root_is_purelib") {
            Some(Bool(true)) => {}
            other => panic!("Root-Is-Purelib is parsed as true: {other:?}"),
        }
        let wheel_tags: Vec<String> = gap9fold_array(&wheel, "tags")
            .iter()
            .filter_map(|item| match item {
                Str(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(wheel_tags, vec!["py3-none-any".to_string()], "the WHEEL Tag agrees with the filename");

        // The dist-info metadata.
        assert_eq!(gap9fold_text(&answer, "dist_info").as_deref(), Some("gap_demo-1.0.0.dist-info"));
        let meta = gap9fold_get(&answer, "metadata");
        assert_eq!(gap9fold_text(meta, "name").as_deref(), Some("gap-demo"));
        assert_eq!(gap9fold_text(meta, "version").as_deref(), Some("1.0.0"));

        // The declared console script.
        let entry_points_rows = gap9fold_array(&answer, "entry_points");
        assert_eq!(entry_points_rows.len(), 1, "the console script is listed");
        let script = &entry_points_rows[0];
        assert_eq!(gap9fold_text(script, "group").as_deref(), Some("console_scripts"));
        assert_eq!(gap9fold_text(script, "name").as_deref(), Some("gap-cli"));
        assert_eq!(gap9fold_text(script, "value").as_deref(), Some("gap_demo.cli:main"));

        // The RECORD verification state machine.
        let record_view = gap9fold_get(&answer, "record");
        assert_eq!(gap9fold_num(record_view, "rows").as_deref(), Some("5"));
        assert!(
            gap9fold_array(record_view, "rows_without_member").is_empty(),
            "every RECORD row names a member"
        );
        let states = gap9fold_get(&answer, "record_states");
        assert_eq!(gap9fold_num(states, "verified").as_deref(), Some("4"), "all four hashed rows verify");
        assert_eq!(gap9fold_num(states, "no_hash").as_deref(), Some("1"), "the RECORD row carries no hash");
        assert_eq!(gap9fold_num(states, "hash_mismatch").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(states, "not_listed").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(states, "not_verified").as_deref(), Some("0"));

        // The coverage chain and the per-member record wire values.
        let coverage = gap9fold_get(&answer, "coverage");
        assert_eq!(gap9fold_text(coverage, "status").as_deref(), Some("complete"));
        assert_eq!(gap9fold_num(coverage, "entries").as_deref(), Some("5"));
        let contents = gap9fold_array(&answer, "contents");
        assert_eq!(contents.len(), 5, "every member is listed");
        let record_of = |name: &str| -> &Json {
            contents
                .iter()
                .find(|row| gap9fold_text(row, "name").as_deref() == Some(name))
                .unwrap_or_else(|| panic!("the contents list the member {name}"))
        };
        assert_eq!(gap9fold_text(record_of("gap_demo/__init__.py"), "record").as_deref(), Some("verified"));
        assert_eq!(gap9fold_text(record_of("gap_demo-1.0.0.dist-info/METADATA"), "record").as_deref(), Some("verified"));
        assert_eq!(gap9fold_text(record_of("gap_demo-1.0.0.dist-info/WHEEL"), "record").as_deref(), Some("verified"));
        assert_eq!(gap9fold_text(record_of("gap_demo-1.0.0.dist-info/entry_points.txt"), "record").as_deref(), Some("verified"));
        assert_eq!(gap9fold_text(record_of("gap_demo-1.0.0.dist-info/RECORD"), "record").as_deref(), Some("no-hash"));

        // The top-level package layout.
        let top_level: Vec<String> = gap9fold_array(&answer, "top_level")
            .iter()
            .filter_map(|item| match item {
                Str(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(top_level, vec!["gap_demo".to_string()], "one top-level package");
    }

    // ------------------------------------------------------------------
    // cluster_artifacts.
    // ------------------------------------------------------------------

    /// One hand-built authenticated Evidence record over a single-node
    /// byte-rooted inventory of `root_sha`; the two members differ only in
    /// their parameters, so both records authenticate independently.
    fn gap9fold_cluster_evidence(member: &str, root_sha: &str, root_format: &str, size: u64) -> Json {
        use crate::compare_artifacts::evidence as ev;
        let root_id = format!(
            "art_{}",
            ev::digest_json(&crate::plist::obj(vec![("sha256", crate::plist::s(root_sha))]))
        );
        let node = crate::plist::obj(vec![
            ("artifact_id", crate::plist::s(&root_id)),
            ("sha256", crate::plist::s(root_sha)),
            ("format", crate::plist::s(root_format)),
            ("size", crate::plist::n_u64(size)),
        ]);
        let occurrence = crate::plist::obj(vec![
            (
                "occurrence_id",
                crate::plist::s(&format!(
                    "occ_{}",
                    ev::digest_json(&crate::plist::obj(vec![("root", crate::plist::s(&root_id))]))
                )),
            ),
            ("logical_path", crate::plist::s(".")),
            ("artifact_id", crate::plist::s(&root_id)),
            ("entry_kind", crate::plist::s("file")),
            ("hash_status", crate::plist::s("verified")),
        ]);
        let nodes = Json::Arr(vec![node]);
        let occurrences = Json::Arr(vec![occurrence]);
        let edges = Json::Arr(Vec::new());
        let contradictions = Json::Arr(Vec::new());
        let graph = crate::plist::obj(vec![
            ("nodes", nodes.clone()),
            ("occurrences", occurrences.clone()),
            ("edges", edges.clone()),
            ("integrity_contradictions", contradictions.clone()),
        ]);
        let graph_sha = ev::digest_json(&graph);
        let manifest = crate::plist::obj(vec![
            ("root_artifact_id", crate::plist::s(&root_id)),
            ("root_sha256", crate::plist::s(root_sha)),
            ("root_format", crate::plist::s(root_format)),
            ("graph_sha256", crate::plist::s(&graph_sha)),
            (
                "manifest_id",
                crate::plist::s(&format!(
                    "agm_{}",
                    ev::digest_json(&crate::plist::obj(vec![
                        ("root_artifact_id", crate::plist::s(&root_id)),
                        ("graph_sha256", crate::plist::s(&graph_sha)),
                    ]))
                )),
            ),
            ("node_count", crate::plist::n_u64(1)),
            ("occurrence_count", crate::plist::n_u64(1)),
            ("edge_count", crate::plist::n_u64(0)),
        ]);
        let coverage = crate::plist::obj(vec![
            ("status", crate::plist::s("complete")),
            ("scope", crate::plist::s("root")),
        ]);
        let inventory = crate::plist::obj(vec![
            ("manifest", manifest),
            ("nodes", nodes),
            ("occurrences", occurrences),
            ("edges", edges),
            ("integrity_contradictions", contradictions),
            ("coverage", coverage),
            ("limitations", Json::Arr(Vec::new())),
        ]);
        // The semantic map authenticate() digests, and the full record.
        let identity = crate::plist::obj(vec![
            ("kind", crate::plist::s("file")),
            ("sha256", crate::plist::s(root_sha)),
            ("format", crate::plist::s(root_format)),
        ]);
        let subject = crate::plist::obj(vec![
            ("identity", identity.clone()),
            ("name", Json::Null),
            ("local_path", Json::Null),
        ]);
        let provider = crate::plist::obj(vec![
            ("id", crate::plist::s("rea-gap9fold-fixture")),
            ("name", crate::plist::s("REA GAP-9 fold fixture provider")),
            ("version", crate::plist::s("1")),
        ]);
        let parameters = crate::plist::obj(vec![("member", crate::plist::s(member))]);
        let semantic = crate::plist::obj(vec![
            ("subject", identity),
            ("provider", provider.clone()),
            ("analysis_profile", Json::Null),
            ("predicate_type", crate::plist::s("artifact-inventory")),
            ("operation", crate::plist::s("inventory_artifact")),
            ("parameters", parameters.clone()),
            ("raw_result", Json::Null),
            ("normalized_result", inventory.clone()),
            ("confidence", crate::plist::s("observed")),
            ("authority", crate::plist::s("shipped-artifact")),
            ("environment", Json::Null),
            ("limitations", Json::Arr(Vec::new())),
            ("relationship_coverage", Json::Null),
            ("locations", Json::Arr(Vec::new())),
            ("evidence_links", Json::Arr(Vec::new())),
        ]);
        let id = format!("ev_{}", ev::digest_json(&semantic));
        crate::plist::obj(vec![
            ("evidence_id", crate::plist::s(&id)),
            ("evidence_format", Json::Num("2".into())),
            ("subject", subject),
            ("provider", provider),
            ("analysis_profile", Json::Null),
            ("predicate_type", crate::plist::s("artifact-inventory")),
            ("operation", crate::plist::s("inventory_artifact")),
            ("parameters", parameters),
            ("raw_result", Json::Null),
            ("normalized_result", inventory),
            ("confidence", crate::plist::s("observed")),
            ("authority", crate::plist::s("shipped-artifact")),
            ("environment", Json::Null),
            ("limitations", Json::Arr(Vec::new())),
            ("relationship_coverage", Json::Null),
            ("locations", Json::Arr(Vec::new())),
            ("evidence_links", Json::Arr(Vec::new())),
        ])
    }

    /// RC-GAP9FOLD-1: cluster_artifacts over two independently authenticated
    /// Evidence records whose inventories share one byte-identical root
    /// places both members in one root-sha256 family, reports the shared
    /// member group with both labels, and partitions the examination.
    #[test]
    fn cluster_artifacts_places_two_byte_identical_members_in_one_family() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("clusters");
        let root_sha = crate::plist::sha256(b"gap9fold-cluster-root");
        let evidence_alpha = gap9fold_cluster_evidence("alpha", &root_sha, "raw", 17);
        let evidence_beta = gap9fold_cluster_evidence("beta", &root_sha, "raw", 17);
        let members = Json::Arr(vec![
            crate::plist::obj(vec![
                ("label", crate::plist::s("alpha-copy")),
                ("evidence", evidence_alpha),
            ]),
            crate::plist::obj(vec![
                ("label", crate::plist::s("beta-copy")),
                ("evidence", evidence_beta),
            ]),
        ]);
        let arguments = crate::plist::obj(vec![("members", members)]).string();
        let reply = gap9fold_call(&root, "cluster_artifacts", &arguments);
        let answer = gap9fold_answer(&reply, "cluster_artifacts");

        assert_eq!(
            gap9fold_text(&answer, "status").as_deref(),
            Some("partitioned"),
            "every examined member was compared"
        );
        let summary = gap9fold_get(&answer, "summary");
        assert_eq!(gap9fold_num(summary, "members_examined").as_deref(), Some("2"));
        assert_eq!(gap9fold_num(summary, "families").as_deref(), Some("1"));
        assert_eq!(gap9fold_num(summary, "shared_member_groups").as_deref(), Some("1"));
        assert_eq!(gap9fold_num(summary, "members_with_complete_inventory").as_deref(), Some("2"));
        assert_eq!(gap9fold_num(summary, "members_without_family").as_deref(), Some("0"));

        // The family itself.
        let families = gap9fold_array(&answer, "families");
        assert_eq!(families.len(), 1, "one root-sha256 family");
        let family = &families[0];
        assert_eq!(
            gap9fold_text(family, "family_id").as_deref(),
            Some(format!("root-{root_sha}").as_str()),
            "the family is keyed by the root content digest"
        );
        assert_eq!(gap9fold_text(family, "tier").as_deref(), Some("root-sha256"));
        let family_members = gap9fold_array(family, "members");
        assert_eq!(family_members.len(), 2, "both members are inside the family");
        let mut labels: Vec<String> = family_members
            .iter()
            .filter_map(|row| gap9fold_text(row, "label"))
            .collect();
        labels.sort();
        assert_eq!(labels, vec!["alpha-copy".to_string(), "beta-copy".to_string()]);

        // The shared member group.
        let shared = gap9fold_array(&answer, "shared_members");
        assert_eq!(shared.len(), 1, "one shared node group");
        let group = &shared[0];
        let root_id = format!(
            "art_{}",
            crate::compare_artifacts::evidence::digest_json(&crate::plist::obj(vec![
                ("sha256", crate::plist::s(&root_sha)),
            ]))
        );
        assert_eq!(gap9fold_text(group, "artifact_id").as_deref(), Some(root_id.as_str()));
        assert_eq!(gap9fold_text(group, "sha256").as_deref(), Some(root_sha.as_str()));
        assert_eq!(gap9fold_num(group, "member_count").as_deref(), Some("2"));
        let observations = gap9fold_array(group, "observations");
        assert_eq!(observations.len(), 2);
        let mut observed_labels: Vec<String> = observations
            .iter()
            .filter_map(|observation| gap9fold_text(observation, "label"))
            .collect();
        observed_labels.sort();
        assert_eq!(observed_labels, vec!["alpha-copy".to_string(), "beta-copy".to_string()]);

        // Nothing left over; the coverage scope is the declared one.
        assert!(gap9fold_array(&answer, "unplaced_members").is_empty());
        assert!(gap9fold_array(&answer, "unique_members").is_empty());
        assert!(gap9fold_array(&answer, "unresolved_members").is_empty());
        let coverage = gap9fold_get(&answer, "coverage");
        assert_eq!(gap9fold_text(coverage, "member_scope").as_deref(), Some("root"));
        assert_eq!(gap9fold_num(coverage, "shared_member_minimum").as_deref(), Some("2"));
    }

    // ------------------------------------------------------------------
    // inspect_cargo_manifest.
    // ------------------------------------------------------------------

    /// RC-GAP9FOLD-1: inspect_cargo_manifest over a real Cargo.toml with one
    /// registry dependency and one path dependency produces zero diagnostics,
    /// complete single-manifest source coverage, and the exact summary
    /// counts, with each dependency row's source classified correctly.
    #[test]
    fn inspect_cargo_manifest_classifies_registry_and_path_dependencies_without_diagnostics() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("cargo");
        let toml = "\
[package]
name = \"gap9-demo\"
version = \"0.1.0\"
edition = \"2021\"

[dependencies]
serde = { version = \"1.0\", default-features = false, optional = true }
gap-local = { path = \"../local\" }

[features]
extra = [\"serde\"]
";
        let path = root.join("Cargo.toml");
        gap9fold_write(&path, toml.as_bytes());
        let path_text = path.to_string_lossy().into_owned();

        let arguments = crate::plist::obj(vec![("path", crate::plist::s(&path_text))]).string();
        let reply = gap9fold_call(&root, "inspect_cargo_manifest", &arguments);
        let answer = gap9fold_answer(&reply, "inspect_cargo_manifest");

        // The manifest identity and artifact.
        assert_eq!(
            gap9fold_text(&answer, "manifest_id").as_deref(),
            Some(format!("cargo_manifest_{}", crate::plist::sha256(toml.as_bytes())).as_str())
        );
        assert_eq!(gap9fold_text(&answer, "format").as_deref(), Some("cargo-toml"));
        let artifact = gap9fold_get(&answer, "artifact");
        assert_eq!(gap9fold_text(artifact, "path").as_deref(), Some(path_text.as_str()));
        assert_eq!(gap9fold_num(artifact, "bytes").as_deref(), Some(toml.len().to_string().as_str()));
        assert_eq!(
            gap9fold_text(artifact, "sha256").as_deref(),
            Some(crate::plist::sha256(toml.as_bytes()).as_str())
        );

        // The single package.
        let packages = gap9fold_array(&answer, "packages");
        assert_eq!(packages.len(), 1, "one package is inventoried");
        let package = &packages[0];
        assert_eq!(gap9fold_text(package, "name").as_deref(), Some("gap9-demo"));
        assert_eq!(gap9fold_text(package, "version").as_deref(), Some("0.1.0"));
        assert_eq!(gap9fold_text(package, "edition").as_deref(), Some("2021"));

        // Both dependency rows classify correctly.
        let dependencies = gap9fold_array(&answer, "dependencies");
        assert_eq!(dependencies.len(), 2, "both declarations are inventoried");
        let serde_row = dependencies
            .iter()
            .find(|row| gap9fold_text(row, "name").as_deref() == Some("serde"))
            .unwrap_or_else(|| panic!("the serde dependency is inventoried"));
        assert_eq!(gap9fold_text(serde_row, "source").as_deref(), Some("registry"));
        assert_eq!(gap9fold_text(serde_row, "requirement").as_deref(), Some("1.0"));
        assert_eq!(
            gap9fold_text(serde_row, "declared_by").as_deref(),
            Some("package"),
            "the declaration is attributed to the package section"
        );
        // The design inventories a registry dependency exactly as written and
        // never resolves it against a registry, so an un-annotated dependency
        // carries a present-but-Null registry field rather than a fabricated
        // "crates.io".
        match gap9fold_field(serde_row, "registry") {
            Some(Null) => {}
            other => panic!("the un-annotated registry dependency is never resolved: {other:?}"),
        }
        match gap9fold_field(serde_row, "optional") {
            Some(Bool(true)) => {}
            other => panic!("serde is optional: {other:?}"),
        }
        match gap9fold_field(serde_row, "default_features") {
            Some(Bool(false)) => {}
            other => panic!("serde default features are off: {other:?}"),
        }
        let local_row = dependencies
            .iter()
            .find(|row| gap9fold_text(row, "name").as_deref() == Some("gap-local"))
            .unwrap_or_else(|| panic!("the gap-local dependency is inventoried"));
        assert_eq!(gap9fold_text(local_row, "source").as_deref(), Some("path"));
        assert_eq!(gap9fold_text(local_row, "source_detail").as_deref(), Some("../local"));

        // The feature row.
        let features = gap9fold_array(&answer, "features");
        assert_eq!(features.len(), 1, "the feature is inventoried");
        assert_eq!(gap9fold_text(&features[0], "name").as_deref(), Some("extra"));
        let enables: Vec<String> = gap9fold_array(&features[0], "enables")
            .iter()
            .filter_map(|item| match item {
                Str(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(enables, vec!["serde".to_string()]);

        // Zero diagnostics and complete single-manifest coverage.
        assert!(gap9fold_array(&answer, "diagnostics").is_empty(), "the manifest raises no diagnostics");
        let summary = gap9fold_get(&answer, "summary");
        assert_eq!(gap9fold_num(summary, "packages").as_deref(), Some("1"));
        assert_eq!(gap9fold_num(summary, "dependencies").as_deref(), Some("2"));
        assert_eq!(gap9fold_num(summary, "path_dependencies").as_deref(), Some("1"));
        assert_eq!(gap9fold_num(summary, "git_dependencies").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(summary, "workspace_dependencies").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(summary, "inherited_dependencies").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(summary, "target_dependencies").as_deref(), Some("0"));
        assert_eq!(gap9fold_num(summary, "diagnostics").as_deref(), Some("0"));
        let source_coverage = gap9fold_get(&answer, "source_coverage");
        assert_eq!(gap9fold_text(source_coverage, "scope").as_deref(), Some("single-manifest-declarations"));
        assert_eq!(
            gap9fold_text(source_coverage, "status").as_deref(),
            Some("complete-within-scope"),
            "zero diagnostics keep the scope complete"
        );
    }

    // ------------------------------------------------------------------
    // inspect_jvm_members.
    // ------------------------------------------------------------------

    /// RC-GAP9FOLD-1: inspect_jvm_members over a real class file pages the
    /// field table completely: the field "count" of descriptor "I" is
    /// reported at its exact file offset with its access flag names, and the
    /// page is exhausted.
    #[test]
    fn inspect_jvm_members_pages_the_field_table_to_exhaustion() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("jvm-members");
        let bytes = gap9fold_class_bytes();
        let path = root.join("Gap.class");
        gap9fold_write(&path, &bytes);
        let path_text = path.to_string_lossy().into_owned();

        let arguments = crate::plist::obj(vec![
            ("path", crate::plist::s(&path_text)),
            ("table", crate::plist::s("fields")),
        ])
        .string();
        let reply = gap9fold_call(&root, "inspect_jvm_members", &arguments);
        let answer = gap9fold_answer(&reply, "inspect_jvm_members");

        assert_eq!(gap9fold_text(&answer, "internal_name").as_deref(), Some("gap/Gap"));
        assert_eq!(gap9fold_text(&answer, "table").as_deref(), Some("fields"));
        let items = gap9fold_array(&answer, "items");
        assert_eq!(items.len(), 1, "the single field is paged");
        let field = &items[0];
        assert_eq!(gap9fold_num(field, "index").as_deref(), Some("0"));
        assert_eq!(gap9fold_text(field, "name").as_deref(), Some("count"));
        assert_eq!(gap9fold_text(field, "descriptor").as_deref(), Some("I"));
        assert_eq!(gap9fold_num(field, "name_index").as_deref(), Some("3"));
        assert_eq!(gap9fold_num(field, "descriptor_index").as_deref(), Some("4"));
        assert_eq!(gap9fold_num(field, "access_flags").as_deref(), Some("1"));
        let flag_names: Vec<String> = gap9fold_array(field, "access_flag_names")
            .iter()
            .filter_map(|item| match item {
                Str(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(flag_names, vec!["public".to_string()]);
        assert_eq!(gap9fold_num(field, "attribute_count").as_deref(), Some("0"));
        // The field entry starts right after the constant pool: 10 header
        // bytes + 79 pool bytes, then access_flags, this_class, super_class,
        // interfaces_count and fields_count -- 10 more bytes -- at offset 99.
        // The entry itself spans access+name+descriptor+attributes_count.
        assert_eq!(gap9fold_num(field, "byte_offset").as_deref(), Some("99"));
        assert_eq!(gap9fold_num(field, "byte_length").as_deref(), Some("8"));

        let coverage = gap9fold_get(&answer, "coverage");
        assert_eq!(gap9fold_text(coverage, "status").as_deref(), Some("page"));
        assert_eq!(gap9fold_num(coverage, "examined").as_deref(), Some("1"));
        assert_eq!(gap9fold_num(coverage, "total").as_deref(), Some("1"));
        match gap9fold_field(coverage, "next_offset") {
            Some(Null) => {}
            other => panic!("the page is exhausted: {other:?}"),
        }
        match gap9fold_field(&answer, "byte_limited") {
            Some(Bool(false)) => {}
            other => panic!("no byte limit was hit: {other:?}"),
        }
        assert!(gap9fold_array(&answer, "limitations").is_empty(), "a clean file discloses nothing");
    }

    // ------------------------------------------------------------------
    // decompile_jvm_artifact.
    // ------------------------------------------------------------------

    /// RC-GAP9FOLD-1: decompile_jvm_artifact over a real .class file runs the
    /// configured Vineflower command in a scratch workspace, publishes the
    /// produced .java file into the output directory, and reports the real
    /// digests of both the produced source and the manifest in the response.
    #[test]
    fn decompile_jvm_artifact_publishes_the_produced_source_and_manifest() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("decompile");
        let launcher = gap9fold_fake_vineflower(&root);
        std::env::set_var("REA_VINEFLOWER_COMMAND", &launcher);
        let bytes = gap9fold_class_bytes();
        let input = root.join("Gap.class");
        gap9fold_write(&input, &bytes);
        let output = root.join("decompiled");

        let arguments = crate::plist::obj(vec![
            ("path", crate::plist::s(&input.to_string_lossy())),
            ("output_directory", crate::plist::s(&output.to_string_lossy())),
        ])
        .string();
        let reply = gap9fold_call(&root, "decompile_jvm_artifact", &arguments);
        let answer = gap9fold_answer(&reply, "decompile_jvm_artifact");

        // The configured client is the environment command at version 9.2.1.
        let client = gap9fold_get(&answer, "client");
        assert_eq!(
            gap9fold_text(client, "command").as_deref(),
            Some(launcher.to_string_lossy().as_ref()),
            "the environment command is the resolved client"
        );
        assert_eq!(gap9fold_text(client, "command_source").as_deref(), Some("environment"));
        assert_eq!(gap9fold_text(client, "version").as_deref(), Some("9.2.1"));

        // The target identity is the real digest of the input bytes.
        let target = gap9fold_get(&answer, "target");
        assert_eq!(gap9fold_text(target, "path").as_deref(), Some(input.to_string_lossy().as_ref()));
        assert_eq!(gap9fold_text(target, "sha256").as_deref(), Some(crate::plist::sha256(&bytes).as_str()));
        assert_eq!(gap9fold_num(target, "bytes").as_deref(), Some(bytes.len().to_string().as_str()));

        // The decompiler ran cleanly.
        let diagnostics = gap9fold_get(&answer, "diagnostics");
        assert_eq!(gap9fold_num(diagnostics, "exit_code").as_deref(), Some("0"));
        match gap9fold_field(diagnostics, "truncated") {
            Some(Bool(false)) => {}
            other => panic!("the run was not truncated: {other:?}"),
        }
        assert_eq!(gap9fold_text(&answer, "source_confidence").as_deref(), Some("inferred"));
        assert_eq!(gap9fold_text(&answer, "compilation_status").as_deref(), Some("not_attempted"));
        assert_eq!(gap9fold_text(&answer, "runtime_equivalence").as_deref(), Some("unknown"));
        assert_eq!(gap9fold_array(&answer, "limitations").len(), 4, "the fixed disclosure set is reported");

        // The produced source is really on disk and its row carries the real
        // digest of the file as written.
        let sources = gap9fold_array(&answer, "sources");
        assert_eq!(sources.len(), 1, "one source was published");
        let source = &sources[0];
        assert_eq!(gap9fold_text(source, "relative_path").as_deref(), Some("sources/GapDecompiled.java"));
        let published = output.join("sources").join("GapDecompiled.java");
        assert!(published.is_file(), "the published source exists at the reported path");
        let published_bytes = std::fs::read(&published).expect("the published source reads back");
        assert_eq!(gap9fold_text(source, "sha256").as_deref(), Some(crate::plist::sha256(&published_bytes).as_str()));
        assert_eq!(gap9fold_num(source, "bytes").as_deref(), Some(published_bytes.len().to_string().as_str()));
        assert_eq!(
            gap9fold_text(source, "path").as_deref(),
            Some(published.to_string_lossy().as_ref()),
            "the row points at the published file"
        );

        // The manifest is a real file whose digest the response reports.
        let manifest = gap9fold_get(&answer, "manifest");
        let manifest_path = output.join("manifest.json");
        assert!(manifest_path.is_file(), "the manifest exists at the reported path");
        let manifest_bytes = std::fs::read(&manifest_path).expect("the manifest reads back");
        assert_eq!(
            gap9fold_text(manifest, "path").as_deref(),
            Some(manifest_path.to_string_lossy().as_ref())
        );
        assert_eq!(gap9fold_text(manifest, "sha256").as_deref(), Some(crate::plist::sha256(&manifest_bytes).as_str()));
        assert_eq!(gap9fold_num(manifest, "bytes").as_deref(), Some(manifest_bytes.len().to_string().as_str()));
        let manifest_json = crate::parse(&String::from_utf8_lossy(&manifest_bytes))
            .unwrap_or_else(|error| panic!("the manifest parses: {error}"));
        assert_eq!(
            gap9fold_text(gap9fold_get(&manifest_json, "client"), "version").as_deref(),
            Some("9.2.1")
        );
        let manifest_sources = match gap9fold_field(&manifest_json, "sources") {
            Some(Arr(items)) => items.len(),
            other => panic!("the manifest carries a sources array: {other:?}"),
        };
        assert_eq!(manifest_sources, 1, "the manifest carries the same source inventory");
    }

    // ------------------------------------------------------------------
    // inspect_jvm_decompiler.
    // ------------------------------------------------------------------

    /// RC-GAP9FOLD-1: inspect_jvm_decompiler resolves the configured
    /// Vineflower command from the environment, probes it, and reports the
    /// real command path, its environment source, and the probed version.
    #[test]
    fn inspect_jvm_decompiler_probes_the_environment_command() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("jvm-decompiler");
        let launcher = gap9fold_fake_vineflower(&root);
        std::env::set_var("REA_VINEFLOWER_COMMAND", &launcher);

        let arguments = crate::plist::obj(Vec::new()).string();
        let reply = gap9fold_call(&root, "inspect_jvm_decompiler", &arguments);
        let answer = gap9fold_answer(&reply, "inspect_jvm_decompiler");

        let client = gap9fold_get(&answer, "client");
        assert_eq!(
            gap9fold_text(client, "command").as_deref(),
            Some(launcher.to_string_lossy().as_ref()),
            "the environment command is the resolved client"
        );
        assert_eq!(gap9fold_text(client, "command_source").as_deref(), Some("environment"));
        assert_eq!(gap9fold_text(client, "version").as_deref(), Some("9.2.1"));
    }

    // ------------------------------------------------------------------
    // verify_solidity_metadata.
    // ------------------------------------------------------------------

    /// The test-side re-derivation of the production IPFS UnixFS leaf
    /// multihash, independent of the module's private chain.
    fn gap9fold_test_varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let low = (value % 128) as u8;
            value /= 128;
            if value > 0 {
                out.push(low | 0x80);
            } else {
                out.push(low);
                break;
            }
        }
        out
    }

    fn gap9fold_test_number_field(field: u64, value: u64) -> Vec<u8> {
        let mut out = gap9fold_test_varint(field * 8);
        out.extend(gap9fold_test_varint(value));
        out
    }

    fn gap9fold_test_bytes_field(field: u64, value: &[u8]) -> Vec<u8> {
        let mut out = gap9fold_test_varint(field * 8 + 2);
        out.extend(gap9fold_test_varint(value.len() as u64));
        out.extend_from_slice(value);
        out
    }

    fn gap9fold_test_ipfs_leaf_multihash_hex(content: &[u8]) -> String {
        let mut unixfs = gap9fold_test_number_field(1, 2);
        if !content.is_empty() {
            unixfs.extend(gap9fold_test_bytes_field(2, content));
        }
        unixfs.extend(gap9fold_test_number_field(3, content.len() as u64));
        let node = gap9fold_test_bytes_field(1, &unixfs);
        let mut multihash = vec![0x12, 0x20];
        multihash.extend(gap9fold_hex_to_raw(&crate::plist::sha256(&node)));
        crate::plist::hex(&multihash)
    }

    /// RC-GAP9FOLD-1: verify_solidity_metadata decodes the CBOR trailer of a
    /// real bytecode file, reads the compiler version from its solc release
    /// bytes, and confirms the recorded ipfs commitment against a multihash
    /// recomputed over the supplied metadata file's exact bytes.
    #[test]
    fn verify_solidity_metadata_matches_the_recorded_ipfs_commitment() {
        let (root, _exchange_gate, _data_gate) = gap9fold_root("solidity");
        let metadata = b"{\"compiler\":{\"version\":\"0.8.20\"},\"language\":\"Solidity\"}".to_vec();
        let metadata_path = root.join("metadata.json");
        gap9fold_write(&metadata_path, &metadata);

        // The commitment is recomputed over the metadata bytes exactly as the
        // production IPFS leaf chain would compute it.
        let commitment = gap9fold_test_ipfs_leaf_multihash_hex(&metadata);
        assert!(commitment.starts_with("1220") && commitment.len() == 68, "the commitment is a 1220 multihash");

        // CBOR: map{ "ipfs": bytes(34), "solc": bytes[0x01,0x01,0x0c] },
        // followed by the u16 big-endian length trailer and the 0xfe prefix.
        let mut cbor: Vec<u8> = vec![0xa2];
        cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
        cbor.push(0x58);
        cbor.push(0x22);
        cbor.extend(gap9fold_hex_to_raw(&commitment));
        cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
        cbor.extend_from_slice(&[0x43, 0x01, 0x01, 0x0c]);
        let cbor_len = cbor.len();
        let mut bytecode: Vec<u8> = vec![0xfe];
        bytecode.extend_from_slice(&cbor);
        bytecode.extend_from_slice(&(cbor_len as u16).to_be_bytes());
        let bytecode_path = root.join("contract.bin");
        gap9fold_write(&bytecode_path, &bytecode);

        let arguments = crate::plist::obj(vec![
            ("path", crate::plist::s(&bytecode_path.to_string_lossy())),
            ("metadata_path", crate::plist::s(&metadata_path.to_string_lossy())),
            ("encoding", crate::plist::s("raw")),
        ])
        .string();
        let reply = gap9fold_call(&root, "verify_solidity_metadata", &arguments);
        let answer = gap9fold_answer(&reply, "verify_solidity_metadata");

        // The artifact identities are the real digests of the supplied files.
        let artifact = gap9fold_get(&answer, "artifact");
        assert_eq!(gap9fold_text(artifact, "encoding").as_deref(), Some("raw"));
        assert_eq!(gap9fold_num(artifact, "bytes").as_deref(), Some(bytecode.len().to_string().as_str()));
        assert_eq!(
            gap9fold_text(artifact, "sha256").as_deref(),
            Some(crate::plist::sha256(&bytecode).as_str())
        );
        let bytecode_view = gap9fold_get(&answer, "bytecode");
        assert_eq!(
            gap9fold_text(bytecode_view, "sha256").as_deref(),
            Some(crate::plist::sha256(&bytecode).as_str())
        );
        let metadata_view = gap9fold_get(&answer, "metadata_file");
        assert_eq!(
            gap9fold_text(metadata_view, "sha256").as_deref(),
            Some(crate::plist::sha256(&metadata).as_str())
        );

        // The trailer decodes fully and carries the solc release version.
        let trailer = gap9fold_get(&answer, "trailer");
        assert_eq!(gap9fold_text(trailer, "status").as_deref(), Some("decoded"));
        assert_eq!(gap9fold_text(trailer, "profile").as_deref(), Some("terminal-cbor-scalars-v1"));
        assert_eq!(gap9fold_num(trailer, "bytecode_offset").as_deref(), Some("1"));
        assert_eq!(gap9fold_num(trailer, "cbor_bytes").as_deref(), Some(cbor_len.to_string().as_str()));
        assert_eq!(gap9fold_array(trailer, "entries").len(), 2, "both CBOR entries are read");
        let compiler = gap9fold_get(trailer, "compiler_version");
        assert_eq!(gap9fold_text(compiler, "representation").as_deref(), Some("release-bytes"));
        assert_eq!(gap9fold_text(compiler, "value").as_deref(), Some("1.1.12"));

        // The commitment matches the recomputed multihash over the metadata.
        let binding = gap9fold_get(&answer, "binding");
        assert_eq!(gap9fold_text(binding, "status").as_deref(), Some("match"));
        assert_eq!(gap9fold_text(binding, "scheme").as_deref(), Some("ipfs"));
        assert_eq!(gap9fold_text(binding, "recorded").as_deref(), Some(commitment.as_str()));
        assert_eq!(gap9fold_text(binding, "computed").as_deref(), Some(commitment.as_str()));
        assert_eq!(gap9fold_array(&answer, "limitations").len(), 3, "the fixed disclosure set is reported");
    }
}